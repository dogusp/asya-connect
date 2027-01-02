//! `Vault`: the QML singleton of the user's own vault. It copies the keeper's [`VaultView`] into
//! properties and passes on what the user asks for; each thing that was asked for ends with `finished`.
//!
//! QML makes it when it first uses it. What happens to the vault before that is in the view by then, and
//! lost changes are told in the window's message too (`Tree`).

use std::pin::Pin;
use std::sync::{Mutex, PoisonError};

use cxx_qt::{CxxQtThread, CxxQtType, Threading};
use cxx_qt_lib::{QString, QStringList};

use crate::bridge::{qtglue, typed};
use crate::vault::{Keeper, News};
use crate::view::vault::{Action, Problem, VaultState, VaultView};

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
        /// The user's own vault, for the QML side. Every property is read-only there.
        ///
        /// Where a call takes a `field`, it is the text field itself and never its text: it is emptied,
        /// whatever becomes of the call.
        ///
        /// (`QObject` below is `cxx_qt::QObject`: cxx-qt declares it itself in every bridge with a QObject
        /// of its own, so a second declaration here would not compile.)
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(QString, state, READ, NOTIFY)]
        #[qproperty(QString, trouble_kind, READ, NOTIFY)]
        #[qproperty(QString, trouble_text, READ, NOTIFY)]
        #[qproperty(QString, locked_text, READ, NOTIFY)]
        #[qproperty(bool, busy, READ, NOTIFY)]
        #[qproperty(bool, keyring_opens, READ, NOTIFY)]
        #[qproperty(bool, keyring_waits, READ, NOTIFY)]
        #[qproperty(bool, unsaved, READ, NOTIFY)]
        #[qproperty(QStringList, key_names, READ, NOTIFY)]
        #[qproperty(QStringList, key_ids, READ, NOTIFY)]
        #[qproperty(QStringList, key_dates, READ, NOTIFY)]
        #[qproperty(QString, key_stage, READ, NOTIFY)]
        #[qproperty(QString, key_text, READ, NOTIFY)]
        #[qproperty(i32, pin_tries_left, READ, NOTIFY)]
        #[qproperty(QString, pin_trouble, READ, NOTIFY)]
        #[qproperty(QString, loss_text, READ, NOTIFY)]
        #[qproperty(QStringList, notices, READ, NOTIFY)]
        #[qproperty(QStringList, old_copies, READ, NOTIFY)]
        type Vault = super::VaultRust;

        /// Something that was asked for is over, and the properties show what came of it. `action` is its
        /// word; `kind` is empty when it went, and else the word for why not, with `text` for the user.
        #[qsignal]
        fn finished(self: Pin<&mut Vault>, action: QString, kind: QString, text: QString);

        /// Whether the same was typed into both fields, for "Repeat". It empties neither. Two empty fields
        /// are the same. Call it again when `textEdited` of either comes.
        #[qinvokable]
        unsafe fn same_text(self: &Vault, field: *mut QObject, other: *mut QObject) -> bool;

        /// Makes a new vault with the password in `field` ("create").
        #[qinvokable]
        unsafe fn create(self: &Vault, field: *mut QObject);

        /// Opens the vault with the password in `field` ("open").
        #[qinvokable]
        unsafe fn open_with_password(self: &Vault, field: *mut QObject);

        /// Opens it with the key in the system's credential store, which may ask the user ("open").
        #[qinvokable]
        fn open_with_keyring(self: &Vault);

        /// Opens it with a security key: a conversation, see `keyStage` ("open").
        #[qinvokable]
        fn open_with_security_key(self: &Vault);

        /// Locks it.
        #[qinvokable]
        fn lock(self: &Vault);

        /// Saves what could not be saved ("save").
        #[qinvokable]
        fn save(self: &Vault);

        /// Changes the password from the one in `current` to the one in `next` ("changePassword").
        #[qinvokable]
        unsafe fn change_password(self: &Vault, current: *mut QObject, next: *mut QObject);

        /// Lets the credential store open the vault ("turnOnKeyring").
        #[qinvokable]
        fn turn_on_keyring(self: &Vault);

        /// The same, in place of a key that it lost. Needs the vault's password ("turnOnKeyring").
        #[qinvokable]
        unsafe fn set_up_keyring_again(self: &Vault, field: *mut QObject);

        /// Lets it open the vault no more. Needs the password ("turnOffKeyring").
        #[qinvokable]
        unsafe fn turn_off_keyring(self: &Vault, field: *mut QObject);

        /// Tells the credential store again what it did not take ("retryKeyring").
        #[qinvokable]
        fn retry_keyring(self: &Vault);

        /// Adds a security key called `name`: a conversation ("addKey"). Needs the vault's password.
        #[qinvokable]
        unsafe fn add_security_key(self: &Vault, field: *mut QObject, name: &QString);

        /// The PIN the security key asked for (`keyStage` is "pin").
        #[qinvokable]
        unsafe fn answer_pin(self: &Vault, field: *mut QObject);

        /// Ends the conversation with the security key; it finishes with the kind "cancelled".
        #[qinvokable]
        fn cancel_key(self: &Vault);

        /// Renames the security key with this id of `keyIds` ("renameKey").
        #[qinvokable]
        fn rename_security_key(self: &Vault, id: &QString, name: &QString);

        /// Lets a security key open the vault no more. Needs the password ("removeKey").
        #[qinvokable]
        unsafe fn remove_security_key(self: &Vault, field: *mut QObject, id: &QString);

        /// Deletes the older versions in `oldCopies` ("removeCopies").
        #[qinvokable]
        fn remove_copies(self: &Vault);

        /// Leaves them as they are.
        #[qinvokable]
        fn keep_copies(self: &Vault);

        /// The user has read `notices`.
        #[qinvokable]
        fn dismiss_notices(self: &Vault);

        /// The user has read `lossText`: it is not told again, also not at the next start.
        #[qinvokable]
        fn loss_read(self: &Vault);
    }

    impl cxx_qt::Initialize for Vault {}
    impl cxx_qt::Threading for Vault {}
}

/// The keeper of the vault, and the `Vault` the QML engine created last. Either may come first.
struct Ends {
    keeper: Option<Keeper>,
    shown: Option<CxxQtThread<qobject::Vault>>,
}

static ENDS: Mutex<Ends> = Mutex::new(Ends {
    keeper: None,
    shown: None,
});

/// Changes one of the two and joins them if both are there.
fn join(change: impl FnOnce(&mut Ends)) {
    let mut ends = ENDS.lock().unwrap_or_else(PoisonError::into_inner);
    change(&mut ends);
    if let (Some(keeper), Some(shown)) = (&ends.keeper, &ends.shown) {
        let shown = shown.clone();
        keeper.listen(Box::new(move |news| {
            shown.queue(move |vault| vault.hear(news)).is_ok()
        }));
    }
}

/// Gives the interface the vault.
pub fn set_keeper(keeper: Keeper) {
    join(|ends| ends.keeper = Some(keeper));
}

/// The vault, as far as it is there.
#[must_use]
pub fn keeper() -> Option<Keeper> {
    ENDS.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .keeper
        .clone()
}

impl cxx_qt::Initialize for qobject::Vault {
    fn initialize(self: Pin<&mut Self>) {
        let shown = self.qt_thread();
        join(|ends| ends.shown = Some(shown));
    }
}

/// The Rust side of `Vault`: what its properties last showed.
pub struct VaultRust {
    state: QString,
    trouble_kind: QString,
    trouble_text: QString,
    locked_text: QString,
    busy: bool,
    keyring_opens: bool,
    keyring_waits: bool,
    unsaved: bool,
    key_names: QStringList,
    key_ids: QStringList,
    key_dates: QStringList,
    key_stage: QString,
    key_text: QString,
    pin_tries_left: i32,
    pin_trouble: QString,
    loss_text: QString,
    notices: QStringList,
    old_copies: QStringList,
}

impl Default for VaultRust {
    fn default() -> Self {
        Self::of(&VaultView::default())
    }
}

fn list<T: AsRef<str>>(texts: impl IntoIterator<Item = T>) -> QStringList {
    texts
        .into_iter()
        .map(|text| QString::from(text.as_ref()))
        .collect()
}

impl VaultRust {
    /// What the properties show of `view`.
    fn of(view: &VaultView) -> Self {
        let trouble = view.trouble.as_ref();
        let details = view.details.as_ref();
        let ways = view.ways.as_ref();
        let keys = details.map_or(&[][..], |details| &details.security_keys[..]);
        // Before the vault is open only the names are known, and nobody vouches for them.
        let key_names = if view.state == VaultState::Open {
            list(keys.iter().map(|key| key.name.as_str()))
        } else {
            list(ways.iter().flat_map(|ways| &ways.security_keys))
        };
        Self {
            state: QString::from(view.state.word()),
            trouble_kind: QString::from(trouble.map_or("", |trouble| trouble.kind)),
            trouble_text: QString::from(trouble.map_or("", |trouble| trouble.text.as_str())),
            locked_text: QString::from(view.locked_text().as_str()),
            busy: view.running > 0,
            keyring_opens: match details {
                Some(details) => details.keyring,
                None => ways.is_some_and(|ways| ways.keyring),
            },
            keyring_waits: details.is_some_and(|details| details.keyring_waits),
            unsaved: details.is_some_and(|details| details.unsaved),
            key_names,
            key_ids: list(keys.iter().map(|key| key.id.to_string())),
            key_dates: list(keys.iter().map(|key| {
                key.added
                    .map_or_else(String::new, |seconds| seconds.to_string())
            })),
            key_stage: QString::from(view.key.stage),
            key_text: QString::from(view.key.text.as_str()),
            pin_tries_left: i32::try_from(view.key.tries_left).unwrap_or(i32::MAX),
            pin_trouble: QString::from(view.key.pin_trouble.as_str()),
            loss_text: QString::from(view.loss.as_ref().map_or("", |loss| loss.text.as_str())),
            notices: list(&view.notices),
            old_copies: list(view.still_open.iter().map(|path| path.to_string_lossy())),
        }
    }
}

/// Our window's number, which Windows' own window for a security key comes in front of.
fn window() -> Option<isize> {
    let id = qtglue::ffi::main_window_id();
    id.strip_prefix("windows:")?.parse().ok()
}

impl qobject::Vault {
    /// Something happened to the vault.
    fn hear(self: Pin<&mut Self>, news: News) {
        match news {
            News::View(view) => self.show(VaultRust::of(&view)),
            News::Finished { action, problem } => {
                let (kind, text) = problem
                    .as_ref()
                    .map_or(("", ""), |problem| (problem.kind, problem.text.as_str()));
                self.finished(
                    QString::from(action.word()),
                    QString::from(kind),
                    QString::from(text),
                );
            }
        }
    }

    /// Copies `new` into the properties, telling QML about each one that changed.
    fn show(mut self: Pin<&mut Self>, new: VaultRust) {
        macro_rules! update {
            ($($field:ident, $notify:ident;)*) => {$(
                if self.as_ref().rust().$field != new.$field {
                    self.as_mut().rust_mut().$field = new.$field;
                    self.as_mut().$notify();
                }
            )*};
        }
        // What the state is about comes before it, so that who waits for the state finds it.
        update! {
            trouble_kind, trouble_kind_changed;
            trouble_text, trouble_text_changed;
            locked_text, locked_text_changed;
            keyring_opens, keyring_opens_changed;
            keyring_waits, keyring_waits_changed;
            unsaved, unsaved_changed;
            key_names, key_names_changed;
            key_ids, key_ids_changed;
            key_dates, key_dates_changed;
            key_text, key_text_changed;
            pin_tries_left, pin_tries_left_changed;
            pin_trouble, pin_trouble_changed;
            key_stage, key_stage_changed;
            loss_text, loss_text_changed;
            notices, notices_changed;
            old_copies, old_copies_changed;
            busy, busy_changed;
            state, state_changed;
        }
    }

    /// Takes what was typed into `field`, and gives it with the keeper to `ask`.
    ///
    /// # Safety
    ///
    /// As [`typed::take`].
    unsafe fn with_typed(
        &self,
        field: *mut cxx_qt::QObject,
        action: Action,
        ask: impl FnOnce(&Keeper, asya_connect_core::SecretString),
    ) {
        // First, so that the field is empty also when there is nobody to ask.
        // SAFETY: the caller's promise above.
        let typed = unsafe { typed::take(field) };
        let Some(keeper) = keeper() else {
            return;
        };
        match typed {
            Some(typed) => ask(&keeper, typed),
            None => keeper.refuse(action, Problem::not_text()),
        }
    }

    // QML gives each call below an object that lives, or null, on the Qt thread.

    unsafe fn same_text(&self, field: *mut cxx_qt::QObject, other: *mut cxx_qt::QObject) -> bool {
        // SAFETY: as said above.
        unsafe { typed::same(field, other) }
    }

    unsafe fn create(&self, field: *mut cxx_qt::QObject) {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::Create, Keeper::create) };
    }

    unsafe fn open_with_password(&self, field: *mut cxx_qt::QObject) {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::Open, Keeper::open_with_password) };
    }

    unsafe fn change_password(&self, current: *mut cxx_qt::QObject, next: *mut cxx_qt::QObject) {
        // SAFETY: as said above.
        let next = unsafe { typed::take(next) };
        let change = |keeper: &Keeper, current| match next {
            Some(next) => keeper.change_password(current, next),
            None => keeper.refuse(Action::ChangePassword, Problem::not_text()),
        };
        // SAFETY: as said above.
        unsafe { self.with_typed(current, Action::ChangePassword, change) };
    }

    unsafe fn set_up_keyring_again(&self, field: *mut cxx_qt::QObject) {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::TurnOnKeyring, Keeper::set_up_keyring_again) };
    }

    unsafe fn turn_off_keyring(&self, field: *mut cxx_qt::QObject) {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::TurnOffKeyring, Keeper::turn_off_keyring) };
    }

    unsafe fn add_security_key(&self, field: *mut cxx_qt::QObject, name: &QString) {
        let add = |keeper: &Keeper, password| {
            keeper.add_security_key(password, String::from(name), window());
        };
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::AddKey, add) };
    }

    unsafe fn answer_pin(&self, field: *mut cxx_qt::QObject) {
        // SAFETY: as said above.
        let pin = unsafe { typed::take(field) };
        if let (Some(keeper), Some(pin)) = (keeper(), pin) {
            keeper.answer_pin(pin);
        }
    }

    unsafe fn remove_security_key(&self, field: *mut cxx_qt::QObject, id: &QString) {
        let remove = |keeper: &Keeper, password| {
            keeper.remove_security_key(password, &String::from(id));
        };
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::RemoveKey, remove) };
    }

    fn with_keeper(&self, ask: impl FnOnce(&Keeper)) {
        if let Some(keeper) = keeper() {
            ask(&keeper);
        }
    }

    fn open_with_keyring(&self) {
        self.with_keeper(Keeper::open_with_keyring);
    }

    fn open_with_security_key(&self) {
        self.with_keeper(|keeper| keeper.open_with_security_key(window()));
    }

    fn lock(&self) {
        self.with_keeper(Keeper::lock);
    }

    fn save(&self) {
        self.with_keeper(Keeper::save);
    }

    fn turn_on_keyring(&self) {
        self.with_keeper(Keeper::turn_on_keyring);
    }

    fn retry_keyring(&self) {
        self.with_keeper(Keeper::retry_keyring);
    }

    fn cancel_key(&self) {
        self.with_keeper(Keeper::cancel_key);
    }

    fn rename_security_key(&self, id: &QString, name: &QString) {
        self.with_keeper(|keeper| {
            keeper.rename_security_key(&String::from(id), String::from(name))
        });
    }

    fn remove_copies(&self) {
        self.with_keeper(Keeper::remove_copies);
    }

    fn keep_copies(&self) {
        self.with_keeper(Keeper::keep_copies);
    }

    fn dismiss_notices(&self) {
        self.with_keeper(Keeper::dismiss_notices);
    }

    fn loss_read(&self) {
        self.with_keeper(Keeper::loss_read);
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_core::{OwnVaultDetails, SecurityKeyId, SecurityKeyInfo, WaysIn};

    use super::*;

    #[test]
    fn a_locked_vault_shows_only_the_names_of_its_keys() {
        let view = VaultView {
            state: VaultState::Locked,
            ways: Some(WaysIn {
                keyring: true,
                security_keys: vec!["Blue key".to_owned()],
            }),
            ..VaultView::default()
        };
        let shown = VaultRust::of(&view);
        assert_eq!(shown.state, QString::from("locked"));
        assert!(shown.keyring_opens);
        assert_eq!(shown.key_names, list(["Blue key"]));
        assert_eq!(shown.key_ids, QStringList::default());
        assert!(!shown.unsaved);
    }

    #[test]
    fn an_open_vault_shows_its_details() {
        let view = VaultView {
            state: VaultState::Open,
            details: Some(OwnVaultDetails {
                keyring: false,
                keyring_waits: true,
                security_keys: vec![SecurityKeyInfo {
                    id: SecurityKeyId::from_bytes([0xab; 16]),
                    name: "Blue key".to_owned(),
                    added: None,
                }],
                unsaved: true,
            }),
            // What the file said before it was opened counts no more.
            ways: Some(WaysIn {
                keyring: true,
                security_keys: Vec::new(),
            }),
            ..VaultView::default()
        };
        let shown = VaultRust::of(&view);
        assert!(!shown.keyring_opens);
        assert!(shown.keyring_waits && shown.unsaved);
        assert_eq!(shown.key_names, list(["Blue key"]));
        assert_eq!(shown.key_ids, list(["ab".repeat(16)]));
        // As long as the others, so that a row finds its own.
        assert_eq!(shown.key_dates, list([""]));
    }
}
