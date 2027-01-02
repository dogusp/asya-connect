//! `Vault`: the QML singleton of the user's own vault. It copies the keeper's [`VaultView`] into
//! properties and passes on what the user asks for; each thing that was asked for has a number and ends
//! with `finished`. The lists of credentials are models of their own (`Credentials`, `ImportItems`), which
//! hear the same news from here, and before `Vault` does.
//!
//! QML makes it when it first uses it. What happens to the vault before that is in the view by then, and
//! lost changes are told in the window's message too (`Tree`).

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use asya_connect_core::{OwnVault, SecretString};
use cxx_qt::{CxxQtThread, CxxQtType, Threading};
use cxx_qt_lib::{QString, QStringList};

use crate::bridge::rows::to_i32;
use crate::bridge::{credentials, imports, qtglue, shell, typed};
use crate::system::security_keys_need;
use crate::vault::{Keeper, News, Request};
use crate::view::vault::credentials::{Importing, removed_text};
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
        /// A call that returns a number asks for something: `finished` comes with that number, once and
        /// always after the call has returned. The number is never 0.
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
        #[qproperty(bool, changed_on_disk, READ, NOTIFY)]
        #[qproperty(bool, ways_in_differ, READ, NOTIFY)]
        #[qproperty(QString, save_over_warning, READ, NOTIFY)]
        #[qproperty(bool, password_confirmed, READ, NOTIFY)]
        #[qproperty(QString, password_reminder, READ, NOTIFY)]
        #[qproperty(bool, has_credential_store, READ, NOTIFY)]
        #[qproperty(QStringList, key_names, READ, NOTIFY)]
        #[qproperty(QStringList, key_ids, READ, NOTIFY)]
        #[qproperty(QStringList, key_dates, READ, NOTIFY)]
        #[qproperty(QString, key_stage, READ, NOTIFY)]
        #[qproperty(QString, key_text, READ, NOTIFY)]
        #[qproperty(i32, pin_tries_left, READ, NOTIFY)]
        #[qproperty(QString, pin_trouble, READ, NOTIFY)]
        #[qproperty(QString, key_calls_itself, READ, NOTIFY)]
        #[qproperty(QString, loss_kind, READ, NOTIFY)]
        #[qproperty(QString, loss_text, READ, NOTIFY)]
        #[qproperty(QStringList, notices, READ, NOTIFY)]
        #[qproperty(QStringList, old_copies, READ, NOTIFY)]
        #[qproperty(QStringList, older_paths, READ, NOTIFY)]
        #[qproperty(QStringList, older_kinds, READ, NOTIFY)]
        #[qproperty(QStringList, older_sizes, READ, NOTIFY)]
        #[qproperty(QStringList, older_dates, READ, NOTIFY)]
        #[qproperty(QStringList, older_opens, READ, NOTIFY)]
        #[qproperty(QString, removed_credential, READ, NOTIFY)]
        #[qproperty(QString, removed_text, READ, NOTIFY)]
        #[qproperty(QString, new_key, READ, NOTIFY)]
        #[qproperty(QString, new_key_text, READ, NOTIFY)]
        #[qproperty(QString, shown_name, READ, NOTIFY)]
        #[qproperty(QString, shown_notes, READ, NOTIFY)]
        #[qproperty(QString, shown_key_file, READ, NOTIFY)]
        #[qproperty(QString, shown_public_key, READ, NOTIFY)]
        #[qproperty(bool, shown_has_passphrase, READ, NOTIFY)]
        #[qproperty(QString, export_file, READ, NOTIFY)]
        #[qproperty(QString, import_file, READ, NOTIFY)]
        #[qproperty(bool, import_is_read, READ, NOTIFY)]
        #[qproperty(i32, import_takes, READ, NOTIFY)]
        #[qproperty(i32, import_replaces, READ, NOTIFY)]
        #[qproperty(i32, replaced_credentials, READ, NOTIFY)]
        #[qproperty(QString, key_allow_command, READ, CONSTANT)]
        #[qproperty(i32, strength_parts, READ, NOTIFY)]
        #[qproperty(QString, strength_word, READ, NOTIFY)]
        #[qproperty(QString, strength_hint, READ, NOTIFY)]
        type Vault = super::VaultRust;

        /// Something that was asked for is over, and the properties show what came of it. `action` is its
        /// word; `kind` is empty when it went, and else the word for why not, with `text` for the user.
        ///
        /// The kinds "cancelled", "replaced" (another conversation with a security key took its place) and
        /// "openedOtherwise" have no text: nothing failed. With "keyNotAllowedByFlatpak" the command in
        /// `text` is also in `keyAllowCommand`, to be copied.
        #[qsignal]
        fn finished(
            self: Pin<&mut Vault>,
            request: i32,
            action: QString,
            kind: QString,
            text: QString,
        );

        /// Whether the same was typed into both fields, for "Repeat". It empties neither. Two empty fields
        /// are the same. Call it again when `textEdited` of either comes.
        #[qinvokable]
        unsafe fn same_text(self: &Vault, field: *mut QObject, other: *mut QObject) -> bool;

        /// Says in `strengthParts` (0 to 4, of a bar of four), `strengthWord` and `strengthHint` how strong
        /// the new password in `field` is, which keeps it. Call it when `textEdited` comes, and with null
        /// when the dialog opens or closes. An empty field has no word and no hint. Advice only: what is
        /// refused, the kinds "emptyPassword" and "passwordTooShort" say. Never for a password that opens
        /// something.
        #[qinvokable]
        unsafe fn show_strength(self: Pin<&mut Vault>, field: *mut QObject);

        /// Makes a new vault with the password in `field` ("create").
        #[qinvokable]
        unsafe fn create(self: &Vault, field: *mut QObject) -> i32;

        /// The same, and this computer's credential store opens it from then on ("create"). Once the vault was
        /// made this has gone, also when the store did not take it: `notices` say so then.
        #[qinvokable]
        unsafe fn create_with_keyring(self: &Vault, field: *mut QObject) -> i32;

        /// Opens the vault with the password in `field` ("open").
        #[qinvokable]
        unsafe fn open_with_password(self: &Vault, field: *mut QObject) -> i32;

        /// Opens it with the key in the system's credential store, which may ask the user ("open").
        #[qinvokable]
        fn open_with_keyring(self: &Vault) -> i32;

        /// Opens it with a security key: a conversation, see `keyStage` ("open").
        #[qinvokable]
        fn open_with_security_key(self: &Vault) -> i32;

        /// Locks it.
        #[qinvokable]
        fn lock(self: &Vault);

        /// Looks at the vault's file again, after trouble with it.
        #[qinvokable]
        fn look_again(self: &Vault);

        /// Saves what could not be saved ("save").
        #[qinvokable]
        fn save(self: &Vault) -> i32;

        /// Saves this version over the one that another program put in its place (`changedOnDisk`), which is
        /// kept beside it ("saveOver"). Ask the user before, with `saveOverWarning`, which has text when
        /// `waysInDiffer`: the two versions open with different things.
        #[qinvokable]
        fn save_over(self: &Vault) -> i32;

        /// Whether the password in `field` is the vault's, while it is open ("checkPassword"). Once it was,
        /// `passwordConfirmed` is true and `passwordReminder` empty until the next lock.
        #[qinvokable]
        unsafe fn check_password(self: &Vault, field: *mut QObject) -> i32;

        /// Gives the open vault the password in `next` in place of a forgotten one, with a security key that
        /// opens it: a conversation ("resetPassword").
        #[qinvokable]
        unsafe fn reset_password_with_security_key(self: &Vault, next: *mut QObject) -> i32;

        /// Changes the password from the one in `current` to the one in `next` ("changePassword").
        #[qinvokable]
        unsafe fn change_password(self: &Vault, current: *mut QObject, next: *mut QObject) -> i32;

        /// Lets the credential store open the vault. Needs the vault's password ("turnOnKeyring").
        #[qinvokable]
        unsafe fn turn_on_keyring(self: &Vault, field: *mut QObject) -> i32;

        /// The same, in place of a key that it lost. Needs the vault's password ("turnOnKeyring").
        #[qinvokable]
        unsafe fn set_up_keyring_again(self: &Vault, field: *mut QObject) -> i32;

        /// Lets it open the vault no more. Needs the password ("turnOffKeyring").
        #[qinvokable]
        unsafe fn turn_off_keyring(self: &Vault, field: *mut QObject) -> i32;

        /// Tells the credential store again what it did not take ("retryKeyring").
        #[qinvokable]
        fn retry_keyring(self: &Vault) -> i32;

        /// Adds a security key called `name`: a conversation ("addKey"). Needs the vault's password.
        #[qinvokable]
        unsafe fn add_security_key(self: &Vault, field: *mut QObject, name: &QString) -> i32;

        /// The PIN the security key asked for (`keyStage` is "pin"). "answerPin" is over when the key has it;
        /// what comes of it the conversation tells. Its kinds are "notText" and "notAsked".
        #[qinvokable]
        unsafe fn answer_pin(self: &Vault, field: *mut QObject) -> i32;

        /// Ends the conversation with the security key; it finishes with the kind "cancelled".
        #[qinvokable]
        fn cancel_key(self: &Vault);

        /// Renames the security key with this id of `keyIds` ("renameKey").
        #[qinvokable]
        fn rename_security_key(self: &Vault, id: &QString, name: &QString) -> i32;

        /// Lets a security key open the vault no more. Needs the password ("removeKey").
        #[qinvokable]
        unsafe fn remove_security_key(self: &Vault, field: *mut QObject, id: &QString) -> i32;

        /// Deletes the older versions in `oldCopies` ("removeCopies").
        #[qinvokable]
        fn remove_copies(self: &Vault) -> i32;

        /// Leaves them as they are.
        #[qinvokable]
        fn keep_copies(self: &Vault);

        /// Deletes the older versions with these `paths` of `olderPaths` ("removeCopies"). It can't be undone:
        /// ask before. The lists `older…` have a row each, the newest first: the kind is "kept" or "damaged",
        /// the size in bytes and the date in seconds since 1970 are empty when nobody knows them, and
        /// `olderOpens` says what opens it. They are known once the vault was open.
        #[qinvokable]
        fn remove_older(self: &Vault, paths: &QStringList) -> i32;

        /// Adds a credential ("addCredential"). `kind` as in `Credentials`; `field` has the password, the token
        /// or the passphrase, empty for a key that has none. The private key of an "sshKey" comes before this,
        /// with `chooseKeyFile` or `pasteKey`, and waits until it is saved. What the kind has no use for is
        /// left out. Its kinds: "credentialName", "credentialField", "noKey".
        #[qinvokable]
        unsafe fn add_credential(
            self: &Vault,
            kind: &QString,
            name: &QString,
            user: &QString,
            notes: &QString,
            field: *mut QObject,
            key_file: &QString,
        ) -> i32;

        /// Puts another secret, with its user name, in the place of the one that the credential `name` has
        /// ("replaceSecret"). The rest as `addCredential`.
        #[qinvokable]
        unsafe fn replace_credential(
            self: &Vault,
            name: &QString,
            kind: &QString,
            user: &QString,
            field: *mut QObject,
            key_file: &QString,
        ) -> i32;

        /// Another user name for a credential, whose secret stays as it is; empty for none ("setUser"). Kind:
        /// "credentialField".
        #[qinvokable]
        fn change_user(self: &Vault, name: &QString, user: &QString) -> i32;

        /// Other notes for a credential ("setNotes").
        #[qinvokable]
        fn change_notes(self: &Vault, name: &QString, notes: &QString) -> i32;

        /// Another name for one ("renameCredential"). Connections refer to it by its name.
        #[qinvokable]
        fn rename_credential(self: &Vault, name: &QString, new_name: &QString) -> i32;

        /// Deletes one at once ("removeCredential"). While `removedCredential` has its name, `undoRemove` puts
        /// it back; `removedText` is for the message.
        #[qinvokable]
        fn remove_credential(self: &Vault, name: &QString) -> i32;

        /// Puts it back ("undoRemove").
        #[qinvokable]
        fn undo_remove(self: &Vault) -> i32;

        /// The message with that Undo is gone: so is the credential, from memory too.
        #[qinvokable]
        fn forget_removed(self: &Vault);

        /// Shows in the properties `shown…` what the editor needs of a credential beside its row
        /// ("showCredential"). They follow what is changed.
        #[qinvokable]
        fn show_credential(self: &Vault, name: &QString) -> i32;

        /// The editor is closed: what it showed, and a key that was not saved, are forgotten.
        #[qinvokable]
        fn close_editor(self: &Vault);

        /// Takes a private key from a file that the user chooses in the system's dialog ("takeKey"). `newKey`
        /// has the file's name then. Kinds: "cancelled" without text, "notAPrivateKey", "disk", "dialog" (the
        /// system has none), "dialogOpen", "locked".
        #[qinvokable]
        fn choose_key_file(self: &Vault) -> i32;

        /// The same, from the clipboard, which keeps it ("takeKey").
        #[qinvokable]
        fn paste_key(self: &Vault) -> i32;

        /// Lets the user say where to write an export ("chooseExport"): `exportFile` has the path then. First
        /// this, while the passwords stay in their fields, and then the export.
        #[qinvokable]
        fn choose_export_file(self: &Vault) -> i32;

        /// Writes the credentials with these `ids` of `Credentials` to `exportFile` ("export"), encrypted with
        /// the password in `next`. The vault's own password is in `field`.
        #[qinvokable]
        unsafe fn export_credentials(
            self: &Vault,
            field: *mut QObject,
            next: *mut QObject,
            ids: &QStringList,
        ) -> i32;

        /// The same with all of them ("export").
        #[qinvokable]
        unsafe fn export_all_credentials(
            self: &Vault,
            field: *mut QObject,
            next: *mut QObject,
        ) -> i32;

        /// The user gives the export up.
        #[qinvokable]
        fn forget_export(self: &Vault);

        /// Lets the user choose an export to read ("chooseImport"): `importFile` has the path then.
        #[qinvokable]
        fn choose_import_file(self: &Vault) -> i32;

        /// Reads it with its own password, which is in `field` ("readExport"). `importIsRead` is true then, and
        /// `ImportItems` has what is in it; nothing is taken over yet.
        #[qinvokable]
        unsafe fn read_export(self: &Vault, field: *mut QObject) -> i32;

        /// Takes over what the answers in `ImportItems` say, all of it or nothing ("import"): `importTakes`
        /// credentials, of which `importReplaces` take the place of the vault's own.
        #[qinvokable]
        fn import_credentials(self: &Vault) -> i32;

        /// The user gives the import up.
        #[qinvokable]
        fn forget_import(self: &Vault);

        /// Gives the `replacedCredentials` that the last import replaced back what they had ("undoImport").
        /// What it added stays.
        #[qinvokable]
        fn undo_import(self: &Vault) -> i32;

        /// The message with that Undo is gone.
        #[qinvokable]
        fn forget_replaced(self: &Vault);

        /// The user has read `notices`.
        #[qinvokable]
        fn dismiss_notices(self: &Vault);

        /// The user has read `lossText`: it is not told again, also not at the next start. `lossKind` says
        /// what it is: "lost", "notKnown", or "keptBeside" when nothing is lost, as it is in a version
        /// beside the vault whose path the text has.
        #[qinvokable]
        fn loss_read(self: &Vault);
    }

    impl cxx_qt::Initialize for Vault {}
    impl cxx_qt::Threading for Vault {}
}

/// What the user reads when something is asked for before the vault is there.
const NOT_YET: &str = "The vault isn't ready yet. Try again in a moment.";

/// The keeper of the vault, and the objects that the QML engine created last. Any of them may come first.
struct Ends {
    keeper: Option<Keeper>,
    shown: Option<CxxQtThread<qobject::Vault>>,
    credentials: Option<CxxQtThread<credentials::qobject::Credentials>>,
    imports: Option<CxxQtThread<imports::qobject::ImportItems>>,
}

static ENDS: Mutex<Ends> = Mutex::new(Ends {
    keeper: None,
    shown: None,
    credentials: None,
    imports: None,
});

/// Changes one of them and joins those that are there.
fn join(change: impl FnOnce(&mut Ends)) {
    let mut ends = ENDS.lock().unwrap_or_else(PoisonError::into_inner);
    change(&mut ends);
    let Some(keeper) = &ends.keeper else {
        return;
    };
    let shown = ends.shown.clone();
    let credentials = ends.credentials.clone();
    let imports = ends.imports.clone();
    keeper.listen(Box::new(move |news| {
        let mut heard = false;
        if let News::View(view) = &news {
            // Before `Vault` hears the end of what was asked for, so that the lists are right by then.
            if let Some(model) = &credentials {
                let list = Arc::clone(&view.credentials);
                heard |= model.queue(move |model| model.show(list)).is_ok();
            }
            if let Some(model) = &imports {
                let import = view.import.clone();
                heard |= model
                    .queue(move |model| model.show(import.as_ref()))
                    .is_ok();
            }
        }
        match &shown {
            Some(vault) => vault.queue(move |vault| vault.hear(news)).is_ok(),
            // Nobody has asked for anything yet.
            None => heard || matches!(news, News::Finished { .. }),
        }
    }));
}

/// The list of the vault's credentials is shown by this one.
pub(super) fn show_credentials_in(model: CxxQtThread<credentials::qobject::Credentials>) {
    join(|ends| ends.credentials = Some(model));
}

/// What is in an export is shown by this one.
pub(super) fn show_imports_in(model: CxxQtThread<imports::qobject::ImportItems>) {
    join(|ends| ends.imports = Some(model));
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
    changed_on_disk: bool,
    ways_in_differ: bool,
    save_over_warning: QString,
    password_confirmed: bool,
    password_reminder: QString,
    has_credential_store: bool,
    key_names: QStringList,
    key_ids: QStringList,
    key_dates: QStringList,
    key_stage: QString,
    key_text: QString,
    pin_tries_left: i32,
    pin_trouble: QString,
    key_calls_itself: QString,
    loss_kind: QString,
    loss_text: QString,
    notices: QStringList,
    old_copies: QStringList,
    older_paths: QStringList,
    older_kinds: QStringList,
    older_sizes: QStringList,
    older_dates: QStringList,
    older_opens: QStringList,
    removed_credential: QString,
    removed_text: QString,
    new_key: QString,
    new_key_text: QString,
    shown_name: QString,
    shown_notes: QString,
    shown_key_file: QString,
    shown_public_key: QString,
    shown_has_passphrase: bool,
    export_file: QString,
    import_file: QString,
    import_is_read: bool,
    import_takes: i32,
    import_replaces: i32,
    replaced_credentials: i32,
    key_allow_command: QString,
    strength_parts: i32,
    strength_word: QString,
    strength_hint: QString,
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

/// A number, or nothing where it is not known.
fn number(number: Option<u64>) -> String {
    number.map_or_else(String::new, |number| number.to_string())
}

fn path(path: Option<&PathBuf>) -> QString {
    path.map_or_else(QString::default, |path| {
        QString::from(&*path.to_string_lossy())
    })
}

impl VaultRust {
    /// What the properties show of `view`.
    fn of(view: &VaultView) -> Self {
        let trouble = view.trouble.as_ref();
        let details = view.details.as_ref();
        let ways = view.ways.as_ref();
        let facts = view.facts.as_ref();
        let fact = |text: Option<&String>| text.map_or_else(QString::default, QString::from);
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
            changed_on_disk: details.is_some_and(|details| details.changed_on_disk),
            ways_in_differ: details.is_some_and(|details| details.ways_in_differ),
            save_over_warning: QString::from(view.save_over_warning()),
            password_confirmed: details.is_some_and(|details| details.password_confirmed),
            password_reminder: QString::from(view.password_reminder()),
            has_credential_store: view.credential_store,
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
            key_calls_itself: QString::from(view.key.calls_itself.as_str()),
            loss_kind: QString::from(view.loss.as_ref().map_or("", |loss| loss.lost.word())),
            loss_text: view.loss.as_ref().map_or_else(QString::default, |loss| {
                QString::from(loss.words().as_str())
            }),
            notices: list(&view.notices),
            old_copies: list(view.still_open.iter().map(|path| path.to_string_lossy())),
            older_paths: list(view.older.iter().map(|older| older.path.to_string_lossy())),
            older_kinds: list(
                view.older
                    .iter()
                    .map(|older| if older.damaged { "damaged" } else { "kept" }),
            ),
            older_sizes: list(view.older.iter().map(|older| number(older.size))),
            older_dates: list(view.older.iter().map(|older| number(older.since))),
            older_opens: list(view.older.iter().map(|older| &older.opens)),
            removed_credential: fact(view.removed.as_ref()),
            removed_text: view.removed.as_ref().map_or_else(QString::default, |name| {
                QString::from(removed_text(name).as_str())
            }),
            new_key: fact(view.new_key.as_ref()),
            new_key_text: QString::from(view.new_key_text.as_str()),
            shown_name: fact(facts.map(|facts| &facts.name)),
            shown_notes: fact(facts.map(|facts| &facts.notes)),
            shown_key_file: fact(facts.map(|facts| &facts.key_file)),
            shown_public_key: fact(facts.map(|facts| &facts.public_key)),
            shown_has_passphrase: facts.is_some_and(|facts| facts.has_passphrase),
            export_file: path(view.export_to.as_ref()),
            import_file: path(view.import_from.as_ref()),
            import_is_read: view.import.is_some(),
            import_takes: to_i32(view.import.as_ref().map_or(0, Importing::taken)),
            import_replaces: to_i32(view.import.as_ref().map_or(0, Importing::replaces)),
            replaced_credentials: to_i32(view.replaced),
            // The same as long as the program runs.
            key_allow_command: QString::from(security_keys_need().unwrap_or_default()),
            // Of what is being typed, not of the vault: `show_strength` has them.
            strength_parts: 0,
            strength_word: QString::default(),
            strength_hint: QString::default(),
        }
    }
}

/// How many parts of the bar are lit for a new password, with the word beside it and the hint below.
fn strength(typed: Option<&SecretString>) -> (i32, String, String) {
    let Some(typed) = typed else {
        return (0, String::new(), String::new());
    };
    let advice = OwnVault::password_advice(typed);
    let hint = advice.hint.map(|hint| hint.to_string());
    (
        i32::from(advice.strength.parts()),
        advice.strength.to_string(),
        hint.unwrap_or_default(),
    )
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
            News::Finished {
                request,
                action,
                problem,
            } => {
                let (kind, text) = problem
                    .as_ref()
                    .map_or(("", ""), |problem| (problem.kind, problem.text.as_str()));
                self.finished(
                    request,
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
            ways_in_differ, ways_in_differ_changed;
            save_over_warning, save_over_warning_changed;
            changed_on_disk, changed_on_disk_changed;
            password_confirmed, password_confirmed_changed;
            password_reminder, password_reminder_changed;
            has_credential_store, has_credential_store_changed;
            key_names, key_names_changed;
            key_ids, key_ids_changed;
            key_dates, key_dates_changed;
            key_text, key_text_changed;
            pin_tries_left, pin_tries_left_changed;
            pin_trouble, pin_trouble_changed;
            key_calls_itself, key_calls_itself_changed;
            key_stage, key_stage_changed;
            loss_kind, loss_kind_changed;
            loss_text, loss_text_changed;
            notices, notices_changed;
            old_copies, old_copies_changed;
            older_paths, older_paths_changed;
            older_kinds, older_kinds_changed;
            older_sizes, older_sizes_changed;
            older_dates, older_dates_changed;
            older_opens, older_opens_changed;
            removed_text, removed_text_changed;
            removed_credential, removed_credential_changed;
            new_key_text, new_key_text_changed;
            new_key, new_key_changed;
            shown_notes, shown_notes_changed;
            shown_key_file, shown_key_file_changed;
            shown_public_key, shown_public_key_changed;
            shown_has_passphrase, shown_has_passphrase_changed;
            shown_name, shown_name_changed;
            export_file, export_file_changed;
            import_file, import_file_changed;
            import_takes, import_takes_changed;
            import_replaces, import_replaces_changed;
            import_is_read, import_is_read_changed;
            replaced_credentials, replaced_credentials_changed;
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
        ask: impl FnOnce(&Keeper, SecretString) -> Request,
    ) -> Request {
        // First, so that the field is empty also when there is nobody to ask.
        // SAFETY: the caller's promise above.
        let typed = unsafe { typed::take(field) };
        let Some(keeper) = keeper() else {
            return self.nobody(action);
        };
        match typed {
            Some(typed) => ask(&keeper, typed),
            None => keeper.refuse(action, Problem::not_text()),
        }
    }

    /// Answers what was asked for before there is a keeper. Such a number is below 0: the keeper's are above.
    fn nobody(&self, action: Action) -> Request {
        static LAST: AtomicI32 = AtomicI32::new(0);
        let request = LAST.fetch_sub(1, Ordering::Relaxed) - 1;
        let news = News::Finished {
            request,
            action,
            problem: Some(Problem::unavailable(NOT_YET)),
        };
        // Later, when the caller has its number.
        if self
            .qt_thread()
            .queue(move |vault| vault.hear(news))
            .is_err()
        {
            tracing::warn!("the interface went away before its request was answered");
        }
        request
    }

    // QML gives each call below an object that lives, or null, on the Qt thread.

    unsafe fn same_text(&self, field: *mut cxx_qt::QObject, other: *mut cxx_qt::QObject) -> bool {
        // SAFETY: as said above.
        unsafe { typed::same(field, other) }
    }

    unsafe fn show_strength(mut self: Pin<&mut Self>, field: *mut cxx_qt::QObject) {
        // SAFETY: as said above.
        let typed = unsafe { typed::read(field) };
        let (parts, word, hint) = strength(typed.as_ref());
        let (word, hint) = (QString::from(word.as_str()), QString::from(hint.as_str()));
        if self.as_ref().rust().strength_hint != hint {
            self.as_mut().rust_mut().strength_hint = hint;
            self.as_mut().strength_hint_changed();
        }
        if self.as_ref().rust().strength_word != word {
            self.as_mut().rust_mut().strength_word = word;
            self.as_mut().strength_word_changed();
        }
        if self.as_ref().rust().strength_parts != parts {
            self.as_mut().rust_mut().strength_parts = parts;
            self.as_mut().strength_parts_changed();
        }
    }

    unsafe fn create(&self, field: *mut cxx_qt::QObject) -> Request {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::Create, Keeper::create) }
    }

    unsafe fn create_with_keyring(&self, field: *mut cxx_qt::QObject) -> Request {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::Create, Keeper::create_with_keyring) }
    }

    unsafe fn turn_on_keyring(&self, field: *mut cxx_qt::QObject) -> Request {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::TurnOnKeyring, Keeper::turn_on_keyring) }
    }

    unsafe fn add_credential(
        &self,
        kind: &QString,
        name: &QString,
        user: &QString,
        notes: &QString,
        field: *mut cxx_qt::QObject,
        key_file: &QString,
    ) -> Request {
        let add = |keeper: &Keeper, secret| {
            keeper.add_credential(
                &String::from(kind),
                String::from(name),
                &String::from(user),
                String::from(notes),
                &secret,
                &String::from(key_file),
            )
        };
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::AddCredential, add) }
    }

    unsafe fn replace_credential(
        &self,
        name: &QString,
        kind: &QString,
        user: &QString,
        field: *mut cxx_qt::QObject,
        key_file: &QString,
    ) -> Request {
        let replace = |keeper: &Keeper, secret| {
            keeper.replace_credential(
                String::from(name),
                &String::from(kind),
                &String::from(user),
                &secret,
                &String::from(key_file),
            )
        };
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::ReplaceSecret, replace) }
    }

    unsafe fn export_credentials(
        &self,
        field: *mut cxx_qt::QObject,
        next: *mut cxx_qt::QObject,
        ids: &QStringList,
    ) -> Request {
        let ids: Vec<String> = ids.iter().map(String::from).collect();
        // SAFETY: as said above.
        unsafe { self.export(field, next, Some(&ids)) }
    }

    unsafe fn export_all_credentials(
        &self,
        field: *mut cxx_qt::QObject,
        next: *mut cxx_qt::QObject,
    ) -> Request {
        // SAFETY: as said above.
        unsafe { self.export(field, next, None) }
    }

    /// # Safety
    ///
    /// As [`typed::take`], for both.
    unsafe fn export(
        &self,
        field: *mut cxx_qt::QObject,
        next: *mut cxx_qt::QObject,
        ids: Option<&[String]>,
    ) -> Request {
        // SAFETY: the caller's promise above.
        let next = unsafe { typed::take(next) };
        let export = |keeper: &Keeper, password| match next {
            Some(next) => keeper.export_credentials(password, next, ids),
            None => keeper.refuse(Action::Export, Problem::not_text()),
        };
        // SAFETY: the caller's promise above.
        unsafe { self.with_typed(field, Action::Export, export) }
    }

    unsafe fn read_export(&self, field: *mut cxx_qt::QObject) -> Request {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::ReadExport, Keeper::read_export) }
    }

    unsafe fn open_with_password(&self, field: *mut cxx_qt::QObject) -> Request {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::Open, Keeper::open_with_password) }
    }

    unsafe fn check_password(&self, field: *mut cxx_qt::QObject) -> Request {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::CheckPassword, Keeper::check_password) }
    }

    unsafe fn reset_password_with_security_key(&self, next: *mut cxx_qt::QObject) -> Request {
        let reset = |keeper: &Keeper, next| keeper.reset_password_with_security_key(next, window());
        // SAFETY: as said above.
        unsafe { self.with_typed(next, Action::ResetPassword, reset) }
    }

    unsafe fn change_password(
        &self,
        current: *mut cxx_qt::QObject,
        next: *mut cxx_qt::QObject,
    ) -> Request {
        // SAFETY: as said above.
        let next = unsafe { typed::take(next) };
        let change = |keeper: &Keeper, current| match next {
            Some(next) => keeper.change_password(current, next),
            None => keeper.refuse(Action::ChangePassword, Problem::not_text()),
        };
        // SAFETY: as said above.
        unsafe { self.with_typed(current, Action::ChangePassword, change) }
    }

    unsafe fn set_up_keyring_again(&self, field: *mut cxx_qt::QObject) -> Request {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::TurnOnKeyring, Keeper::set_up_keyring_again) }
    }

    unsafe fn turn_off_keyring(&self, field: *mut cxx_qt::QObject) -> Request {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::TurnOffKeyring, Keeper::turn_off_keyring) }
    }

    unsafe fn add_security_key(&self, field: *mut cxx_qt::QObject, name: &QString) -> Request {
        let add = |keeper: &Keeper, password| {
            keeper.add_security_key(password, String::from(name), window())
        };
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::AddKey, add) }
    }

    unsafe fn answer_pin(&self, field: *mut cxx_qt::QObject) -> Request {
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::AnswerPin, Keeper::answer_pin) }
    }

    unsafe fn remove_security_key(&self, field: *mut cxx_qt::QObject, id: &QString) -> Request {
        let remove =
            |keeper: &Keeper, password| keeper.remove_security_key(password, &String::from(id));
        // SAFETY: as said above.
        unsafe { self.with_typed(field, Action::RemoveKey, remove) }
    }

    /// What needs no answer: before there is a keeper there is nothing to lock, to end or to read.
    fn with_keeper(&self, ask: impl FnOnce(&Keeper)) {
        if let Some(keeper) = keeper() {
            ask(&keeper);
        }
    }

    fn request(&self, action: Action, ask: impl FnOnce(&Keeper) -> Request) -> Request {
        match keeper() {
            Some(keeper) => ask(&keeper),
            None => self.nobody(action),
        }
    }

    fn open_with_keyring(&self) -> Request {
        self.request(Action::Open, Keeper::open_with_keyring)
    }

    fn open_with_security_key(&self) -> Request {
        self.request(Action::Open, |keeper| {
            keeper.open_with_security_key(window())
        })
    }

    fn lock(&self) {
        self.with_keeper(Keeper::lock);
    }

    fn save(&self) -> Request {
        self.request(Action::Save, Keeper::save)
    }

    fn save_over(&self) -> Request {
        self.request(Action::SaveOver, Keeper::save_over)
    }

    fn retry_keyring(&self) -> Request {
        self.request(Action::RetryKeyring, Keeper::retry_keyring)
    }

    fn look_again(&self) {
        self.with_keeper(Keeper::look_again);
    }

    fn cancel_key(&self) {
        self.with_keeper(Keeper::cancel_key);
    }

    fn rename_security_key(&self, id: &QString, name: &QString) -> Request {
        self.request(Action::RenameKey, |keeper| {
            keeper.rename_security_key(&String::from(id), String::from(name))
        })
    }

    fn remove_copies(&self) -> Request {
        self.request(Action::RemoveCopies, Keeper::remove_copies)
    }

    fn keep_copies(&self) {
        self.with_keeper(Keeper::keep_copies);
    }

    fn remove_older(&self, paths: &QStringList) -> Request {
        let paths: Vec<String> = paths.iter().map(String::from).collect();
        self.request(Action::RemoveCopies, |keeper| keeper.remove_older(&paths))
    }

    fn change_user(&self, name: &QString, user: &QString) -> Request {
        self.request(Action::SetUser, |keeper| {
            keeper.set_user(String::from(name), &String::from(user))
        })
    }

    fn change_notes(&self, name: &QString, notes: &QString) -> Request {
        self.request(Action::SetNotes, |keeper| {
            keeper.set_notes(String::from(name), String::from(notes))
        })
    }

    fn rename_credential(&self, name: &QString, new_name: &QString) -> Request {
        self.request(Action::RenameCredential, |keeper| {
            keeper.rename_credential(String::from(name), String::from(new_name))
        })
    }

    fn remove_credential(&self, name: &QString) -> Request {
        self.request(Action::RemoveCredential, |keeper| {
            keeper.remove_credential(String::from(name))
        })
    }

    fn undo_remove(&self) -> Request {
        self.request(Action::UndoRemove, Keeper::undo_remove)
    }

    fn forget_removed(&self) {
        self.with_keeper(Keeper::forget_removed);
    }

    fn show_credential(&self, name: &QString) -> Request {
        self.request(Action::ShowCredential, |keeper| {
            keeper.show_credential(String::from(name))
        })
    }

    fn close_editor(&self) {
        self.with_keeper(Keeper::close_editor);
    }

    fn choose_key_file(&self) -> Request {
        self.request(Action::TakeKey, |keeper| {
            keeper.choose_key_file(shell::dialogs(), shell::parent_window())
        })
    }

    fn paste_key(&self) -> Request {
        self.request(Action::TakeKey, |keeper| match typed::pasted() {
            Some(text) => keeper.paste_key(&text),
            None => keeper.refuse(Action::TakeKey, Problem::no_key()),
        })
    }

    fn choose_export_file(&self) -> Request {
        self.request(Action::ChooseExport, |keeper| {
            keeper.choose_export_file(shell::dialogs(), shell::parent_window())
        })
    }

    fn forget_export(&self) {
        self.with_keeper(Keeper::forget_export);
    }

    fn choose_import_file(&self) -> Request {
        self.request(Action::ChooseImport, |keeper| {
            keeper.choose_import_file(shell::dialogs(), shell::parent_window())
        })
    }

    fn import_credentials(&self) -> Request {
        self.request(Action::Import, Keeper::import_credentials)
    }

    fn forget_import(&self) {
        self.with_keeper(Keeper::forget_import);
    }

    fn undo_import(&self) -> Request {
        self.request(Action::UndoImport, Keeper::undo_import)
    }

    fn forget_replaced(&self) {
        self.with_keeper(Keeper::forget_replaced);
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
    use crate::view::vault::copies::Older;

    #[test]
    fn a_new_password_has_a_strength_and_an_empty_field_has_none() {
        assert_eq!(strength(None), (0, String::new(), String::new()));
        let (parts, word, hint) = strength(Some(&SecretString::from("abc")));
        assert_eq!((parts, word.as_str()), (0, "Too short"));
        assert!(hint.contains("at least"));
        let (parts, _, hint) = strength(Some(&SecretString::from("Vq7#mZ2!xL9$wT4&kR8*")));
        assert_eq!((parts, hint.as_str()), (4, ""));
    }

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
                changed_on_disk: true,
                ways_in_differ: true,
                password_confirmed: false,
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
        assert!(shown.keyring_waits && shown.unsaved && shown.changed_on_disk);
        assert!(shown.ways_in_differ);
        assert_ne!(shown.save_over_warning, QString::default());
        assert!(!shown.password_confirmed);
        assert!(!shown.password_reminder.is_empty());
        assert_eq!(shown.key_names, list(["Blue key"]));
        assert_eq!(shown.key_ids, list(["ab".repeat(16)]));
        // As long as the others, so that a row finds its own.
        assert_eq!(shown.key_dates, list([""]));
    }

    /// A row finds its own in every list, also where something is not known.
    #[test]
    fn the_older_versions_have_a_row_each() {
        let older = |path: &str, damaged, size| Older {
            path: PathBuf::from(path),
            damaged,
            size,
            since: Some(7),
            opens: "Made up.".to_owned(),
        };
        let view = VaultView {
            older: vec![
                older("vault.asyc.kept-7", false, Some(412)),
                older("vault.asyc.damaged-7", true, None),
            ],
            ..VaultView::default()
        };
        let shown = VaultRust::of(&view);
        assert_eq!(
            shown.older_paths,
            list(["vault.asyc.kept-7", "vault.asyc.damaged-7"])
        );
        assert_eq!(shown.older_kinds, list(["kept", "damaged"]));
        assert_eq!(shown.older_sizes, list(["412", ""]));
        assert_eq!(shown.older_dates, list(["7", "7"]));
        assert_eq!(shown.older_opens, list(["Made up.", "Made up."]));
    }
}
