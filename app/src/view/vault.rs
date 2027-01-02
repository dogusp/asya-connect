//! The user's own vault as the interface shows it: its state, the ways to open it, a conversation with a
//! security key, and the words for what went wrong (the boards `security-key` and `vault-trouble`). Never
//! a secret: what is typed goes the other way (`crate::bridge::typed`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use asya_connect_core::{
    ByOthers, Changed, CredentialInfo, Exposure, KeptBackup, KeptReason, KeyStep, LockReason,
    OwnVaultDetails, OwnVaultError, OwnVaultFailure, OwnVaultOpened, PinTrouble, Saved,
    SecretStoreError, SecurityKeyError, VaultFile, WaysIn,
};

use self::copies::{Older, SAVE_OVER_WARNING};
use self::credentials::{Facts, Importing};
use super::message::isolate;

pub mod copies;
pub mod credentials;

/// What the vault is now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VaultState {
    /// It was not looked at yet.
    #[default]
    Reading,
    /// There can be none here; [`VaultView::trouble`] says why.
    Unavailable,
    /// There is no vault yet: one can be made.
    Missing,
    /// It can be opened in the [`VaultView::ways`].
    Locked,
    /// It is open.
    Open,
    /// It is being locked, as soon as a change is saved. Nothing can be done with it any more.
    Locking,
    /// Its file cannot be read; [`VaultView::trouble`] says why.
    Broken,
}

impl VaultState {
    /// The word QML knows it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Reading => "reading",
            Self::Unavailable => "unavailable",
            Self::Missing => "none",
            Self::Locked => "locked",
            Self::Open => "open",
            Self::Locking => "locking",
            Self::Broken => "broken",
        }
    }
}

/// Something the user asked of the vault. Its end is told with its word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// A new vault.
    Create,
    /// Opening it, in any way.
    Open,
    /// Saving what could not be saved before.
    Save,
    /// Saving this version over the one that another program put in its place.
    SaveOver,
    /// Whether the user still knows the password.
    CheckPassword,
    /// Another password.
    ChangePassword,
    /// Another password in place of a forgotten one, which a security key allows.
    ResetPassword,
    /// The credential store opens it from now on, or anew.
    TurnOnKeyring,
    /// It does not any more.
    TurnOffKeyring,
    /// Telling the credential store again.
    RetryKeyring,
    /// One more security key.
    AddKey,
    /// Another name for one.
    RenameKey,
    /// One less.
    RemoveKey,
    /// Deleting older versions of the vault.
    RemoveCopies,
    /// The PIN a security key asked for, given to it.
    AnswerPin,
    /// One more credential.
    AddCredential,
    /// Another secret for one.
    ReplaceSecret,
    /// Another user name for one.
    SetUser,
    /// Other notes for one.
    SetNotes,
    /// Another name for one.
    RenameCredential,
    /// One less.
    RemoveCredential,
    /// The one that was removed last is put back.
    UndoRemove,
    /// What the editor shows of one.
    ShowCredential,
    /// A private key from a file, or pasted, for the one that is added or changed next.
    TakeKey,
    /// The file for an export, in the system's dialog.
    ChooseExport,
    /// Writing credentials to an encrypted file.
    Export,
    /// The file of an import, in the system's dialog.
    ChooseImport,
    /// Reading it.
    ReadExport,
    /// Taking credentials over from it.
    Import,
    /// What an import replaced is put back.
    UndoImport,
}

impl Action {
    /// The word QML knows it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Open => "open",
            Self::Save => "save",
            Self::SaveOver => "saveOver",
            Self::CheckPassword => "checkPassword",
            Self::ChangePassword => "changePassword",
            Self::ResetPassword => "resetPassword",
            Self::TurnOnKeyring => "turnOnKeyring",
            Self::TurnOffKeyring => "turnOffKeyring",
            Self::RetryKeyring => "retryKeyring",
            Self::AddKey => "addKey",
            Self::RenameKey => "renameKey",
            Self::RemoveKey => "removeKey",
            Self::RemoveCopies => "removeCopies",
            Self::AnswerPin => "answerPin",
            Self::AddCredential => "addCredential",
            Self::ReplaceSecret => "replaceSecret",
            Self::SetUser => "setUser",
            Self::SetNotes => "setNotes",
            Self::RenameCredential => "renameCredential",
            Self::RemoveCredential => "removeCredential",
            Self::UndoRemove => "undoRemove",
            Self::ShowCredential => "showCredential",
            Self::TakeKey => "takeKey",
            Self::ChooseExport => "chooseExport",
            Self::Export => "export",
            Self::ChooseImport => "chooseImport",
            Self::ReadExport => "readExport",
            Self::Import => "import",
            Self::UndoImport => "undoImport",
        }
    }
}

/// Why something did not go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// The word QML decides by: which field it is about, which buttons to offer.
    pub kind: &'static str,
    /// What the user reads.
    pub text: String,
}

impl Problem {
    fn new(kind: &'static str, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }

    /// There is no vault to ask.
    #[must_use]
    pub fn unavailable(why: &str) -> Self {
        Self::new("unavailable", why)
    }

    /// What was typed is no text: half a character, which nobody can type by hand.
    #[must_use]
    pub fn not_text() -> Self {
        Self::new("notText", "This can't be used. Type it again.")
    }

    /// The list on the screen is an old one.
    #[must_use]
    pub fn no_such_key() -> Self {
        Self::new("noSuchKey", "This security key is not in the vault.")
    }

    /// Another conversation with a security key took the place of this one. Nothing failed.
    #[must_use]
    pub fn replaced() -> Self {
        Self::new("replaced", "")
    }

    /// The vault was opened in another way while the security key was asked. Nothing failed.
    #[must_use]
    pub fn opened_otherwise() -> Self {
        Self::new("openedOtherwise", "")
    }

    /// A PIN was typed, and no security key asks for one now.
    #[must_use]
    pub fn not_asked() -> Self {
        Self::new("notAsked", "The security key doesn't ask for its PIN now.")
    }

    /// [`Problem::of`] for a conversation with a security key. `need` is the command that lets Asya Connect
    /// see the keys, where its sandbox hides them (`crate::system::security_keys_need`): a key is then not
    /// found, or is known to be there and cannot be opened, whatever the computer's own rules say.
    #[must_use]
    pub fn of_key(error: &OwnVaultError, need: Option<&str>) -> Self {
        match (error, need) {
            (
                OwnVaultError::SecurityKey(SecurityKeyError::NotFound | SecurityKeyError::NoAccess),
                Some(command),
            ) => Self::new(
                "keyNotAllowedByFlatpak",
                format!(
                    "Flatpak doesn't let Asya Connect see security keys. Allow it once:\n{command}\n\
                     Then start Asya Connect again."
                ),
            ),
            _ => Self::of(error),
        }
    }

    /// The words for an error of the vault.
    #[must_use]
    pub fn of(error: &OwnVaultError) -> Self {
        match error {
            OwnVaultError::Locked => {
                Self::new("locked", "The vault is locked. Nothing was changed.")
            }
            OwnVaultError::AlreadyOpen => Self::new("alreadyOpen", "The vault is open already."),
            OwnVaultError::Cancelled => Self::new("cancelled", ""),
            OwnVaultError::Closed => Self::new("closing", "Asya Connect is closing."),
            OwnVaultError::NotSaved(failure) => Self::not_saved(&failure.error),
            OwnVaultError::Vault(failure) => Self::of_vault(failure),
            OwnVaultError::Keyring(error) => Self::new("keyring", sentence(&error.to_string())),
            OwnVaultError::KeyringHasNoKey => Self::new(
                "keyringLostKey",
                "This computer's credential store has no key for the vault any more. Open the vault \
                 with its password, then turn automatic unlock on again.",
            ),
            OwnVaultError::SecurityKey(error) => of_security_key(error),
            OwnVaultError::Export(error) => credentials::of_export(error),
            OwnVaultError::LeftOnKey(error) => Self::new(
                "leftOnKey",
                format!(
                    "{} An entry for Asya Connect was left on the key. It opens nothing. Delete it in \
                     the key's own program, or in the system's settings.",
                    Self::of(error).text
                )
                .trim_start(),
            ),
            _ => Self::new("failed", "This failed inside Asya Connect."),
        }
    }

    /// The change is in the open vault, and not in its file.
    fn not_saved(failure: &OwnVaultFailure) -> Self {
        let next = match failure {
            // Trying again changes nothing: one of the two has to be chosen.
            OwnVaultFailure::ChangedOnDisk => {
                "Save this version, which keeps the other one beside it. Or lock the vault, which keeps \
                 this one beside it, and open the other."
            }
            _ => "It is tried again with the next change, and when the vault locks.",
        };
        Self::new(
            "notSaved",
            format!(
                "Your last change isn't saved. {} {next}",
                Self::of_vault(failure).text
            ),
        )
    }

    fn of_vault(failure: &OwnVaultFailure) -> Self {
        use OwnVaultFailure as F;
        match failure {
            F::NotFound => Self::new("none", "There is no vault yet."),
            F::AlreadyExists => Self::new("alreadyExists", "There is a vault already."),
            F::InUse => Self::new(
                "inUse",
                "Another Asya Connect of yours has the vault open, perhaps in another session.",
            ),
            F::WrongPassword => Self::new("wrongPassword", "The password is wrong."),
            F::EmptyPassword => Self::new("emptyPassword", "Type a password."),
            F::PasswordTooShort { min } => Self::new(
                "passwordTooShort",
                format!("Use at least {min} characters."),
            ),
            F::WrongKeyringKey => Self::new(
                "keyringLostKey",
                "The key in this computer's credential store doesn't open the vault. Open the vault \
                 with its password, then turn automatic unlock on again.",
            ),
            F::NoKeyringSlot => Self::new("noKeyring", "Automatic unlock is turned off."),
            F::WrongSecurityKey => Self::new(
                "securityKey",
                "This security key doesn't open the vault. It may have been reset since it was added.",
            ),
            F::NoSecurityKeySlot => Self::no_such_key(),
            F::InvalidSecurityKeyName => Self::new("name", "A security key can't have this name."),
            F::DuplicateSecurityKeyName => {
                Self::new("name", "Another security key has this name already.")
            }
            F::UnsupportedVersion { .. } => Self::new(
                "newer",
                "This vault was saved by a newer Asya Connect. Update Asya Connect to open it. \
                 Nothing was changed.",
            ),
            F::Damaged { .. } => Self::new("damaged", sentence(&failure.to_string())),
            F::ChangedOnDisk => Self::new(
                "changedOnDisk",
                "The vault file was changed by something else. A sync program may have put an older \
                 file there.",
            ),
            F::OlderThanBackup { error, .. } => Self {
                kind: Self::of_vault(error).kind,
                text: sentence(&failure.to_string()),
            },
            F::NotEnoughMemory { .. } | F::OutOfMemory => {
                Self::new("memory", sentence(&failure.to_string()))
            }
            F::UnsafeFolder(_) | F::NoPrivateDisk => {
                Self::new("folder", sentence(&failure.to_string()))
            }
            F::Entry(error) => credentials::of_entry(error),
            // What the system said is not part of the error's own words.
            F::Io { step, source } => {
                Self::new("disk", sentence(&format!("{step} failed: {source}")))
            }
            other => Self::new("failed", sentence(&other.to_string())),
        }
    }
}

fn of_security_key(error: &SecurityKeyError) -> Problem {
    use SecurityKeyError as E;
    let (kind, text) = match error {
        E::NotFound => (
            "keyNotFound",
            "No key found. Put it in, or try another port.",
        ),
        E::NotOfThisVault => ("keyNotOfVault", "This is not a key that opens this vault."),
        E::AddedAlready { name: Some(name) } => {
            return Problem::new(
                "keyAddedAlready",
                format!("{} opens this vault already.", isolate(name)),
            );
        }
        E::AddedAlready { name: None } => ("keyAddedAlready", "This key opens this vault already."),
        E::NotCapable => (
            "keyNotCapable",
            "This key can't open a vault: it lacks “hmac-secret”. Keys made for FIDO2 usually have it.",
        ),
        E::NoPin => (
            "keyNoPin",
            "This key has no PIN. Set one first, then add it.",
        ),
        E::PinMustChange => (
            "keyPinMustChange",
            "This key wants a new PIN before it does anything else.",
        ),
        E::TakeOut => (
            "keyTakeOut",
            "Take the key out and put it in again before the next try.",
        ),
        E::LockedItself => (
            "keyLocked",
            "The key has locked itself. Only a reset opens it, which erases what is on it. Use your \
             password.",
        ),
        E::NotTouched => ("keyNotTouched", "Nobody touched the key."),
        E::NoPinGiven => ("keyNoPinGiven", "Nobody typed the key's PIN. Try again."),
        E::TakenOut => ("keyTakenOut", "The key was taken out. Put it in again."),
        E::NoAccess => (
            "keyNoAccess",
            "This computer doesn't let you use the key. The guide says which udev rule is missing.",
        ),
        E::InUse => (
            "keyInUse",
            "Another program is using the key. Close it and try again.",
        ),
        E::Refused => ("keyRefused", "You refused on the key."),
        E::Full => (
            "keyFull",
            "The key has no room left. Remove something from it with its maker's program.",
        ),
        E::Unsupported => (
            "keyUnsupported",
            "This Windows can't get a secret from a security key. Windows 11 with its updates can.",
        ),
        other => return Problem::new("keyFailed", sentence(&other.to_string())),
    };
    Problem::new(kind, text)
}

/// An error's words as a sentence: with a capital and a full stop.
pub(crate) fn sentence(words: &str) -> String {
    let mut letters = words.chars();
    let Some(first) = letters.next() else {
        return String::new();
    };
    let mut text: String = first.to_uppercase().collect();
    text.push_str(letters.as_str());
    if !text.ends_with(['.', '!', '?']) {
        text.push('.');
    }
    text
}

/// A conversation with a security key, as far as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyView {
    /// The word QML knows the step by: `putIn`, `choose`, `working`, `touchToAdd`, `touch`,
    /// `systemWindow`, `pin`; empty while there is no conversation.
    pub stage: &'static str,
    /// What the user is to do.
    pub text: String,
    /// How many wrong PINs the key still takes; 0 while it asks for none.
    pub tries_left: u32,
    /// Why the PIN is asked for again; empty the first time.
    pub pin_trouble: String,
    /// What the key that asks for its PIN calls itself, if it says so. Nobody vouches for it.
    pub calls_itself: String,
}

impl KeyView {
    /// It was asked for, and the key did not say anything yet.
    #[must_use]
    pub fn begun() -> Self {
        Self::step(&KeyStep::Working)
    }

    /// What to do now.
    #[must_use]
    pub fn step(step: &KeyStep) -> Self {
        let (stage, text) = match step {
            KeyStep::PutIn => ("putIn", "Put in your security key".to_owned()),
            KeyStep::Choose => ("choose", "Touch the key you want".to_owned()),
            KeyStep::TouchToAdd => ("touchToAdd", "Touch your key".to_owned()),
            KeyStep::Touch { key: Some(name) } => {
                ("touch", format!("Touch {} to unlock", isolate(name)))
            }
            KeyStep::Touch { key: None } => ("touch", "Touch your key once more".to_owned()),
            KeyStep::SystemWindow => ("systemWindow", "Follow Windows' window.".to_owned()),
            _ => ("working", "The key is working".to_owned()),
        };
        Self {
            stage,
            text,
            ..Self::default()
        }
    }

    /// The key that calls itself `key` asks for its PIN.
    #[must_use]
    pub fn pin(key: Option<&str>, tries_left: u32, trouble: Option<PinTrouble>) -> Self {
        let pin_trouble = match trouble {
            None => String::new(),
            Some(PinTrouble::TooShort(least)) => format!(
                "This PIN is too short. It has at least {least} characters. No try was lost."
            ),
            Some(PinTrouble::TooLong) => {
                "This PIN is too long for any key. No try was lost.".to_owned()
            }
            Some(_) => {
                let tries = if tries_left == 1 { "try" } else { "tries" };
                format!("The PIN is wrong. {tries_left} {tries} left, then the key locks itself.")
            }
        };
        Self {
            stage: "pin",
            text: "Enter the key's PIN".to_owned(),
            tries_left,
            pin_trouble,
            calls_itself: key.unwrap_or_default().to_owned(),
        }
    }
}

/// Whether changes of the vault are gone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lost {
    /// Nothing is: what the vault file did not take is in a version beside it.
    #[default]
    Nothing,
    /// Nobody saw what became of them.
    NotKnown,
    /// They are.
    Certain,
}

impl Lost {
    /// The word QML knows it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Nothing => "keptBeside",
            Self::NotKnown => "notKnown",
            Self::Certain => "lost",
        }
    }
}

/// Changes of the vault that are not in its file. Told until the user has seen it, also after a new start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loss {
    /// Whether they are gone.
    pub lost: Lost,
    /// Versions of the vault beside its file, with changes that it does not have. They are whole vaults.
    pub copies: Vec<PathBuf>,
    text: String,
    /// What opens the vault's file opens `copies` too.
    same_password: bool,
}

impl Loss {
    fn new(lost: Lost, text: impl Into<String>) -> Self {
        Self {
            lost,
            copies: Vec::new(),
            text: text.into(),
            same_password: true,
        }
    }

    /// The vault was locked, and saving its changes failed once more. They are in `copy`, if there is one,
    /// which opens with other things than the vault's file when `ways_in_differ`.
    #[must_use]
    pub fn unsaved(failure: &OwnVaultFailure, copy: Option<PathBuf>, ways_in_differ: bool) -> Self {
        let why = Problem::of_vault(failure).text;
        match copy {
            Some(copy) => Self {
                copies: vec![copy],
                same_password: !ways_in_differ,
                ..Self::new(
                    Lost::Nothing,
                    format!(
                        "The last changes to your vault could not be saved in its file. {why} Nothing is \
                         lost."
                    ),
                )
            },
            None => Self::new(
                Lost::Certain,
                format!(
                    "The last changes to your vault could not be saved and are lost. {why} The vault is \
                     as it was last saved: look at what you changed last."
                ),
            ),
        }
    }

    /// A mistake of ours ended it. Whether there was something to lose, nobody knows.
    #[must_use]
    pub fn mistake() -> Self {
        Self::new(
            Lost::NotKnown,
            "Asya Connect made a mistake with your vault and locked it. The vault is as it was last \
             saved, and your last change may be lost. Look at what you changed last.",
        )
    }

    /// The disk did not answer before Asya Connect had to end.
    #[must_use]
    pub fn not_known() -> Self {
        Self::new(
            Lost::NotKnown,
            "Asya Connect had to close before it saw whether the last change to your vault was saved. \
             Look at what you changed last.",
        )
    }

    /// It happened when Asya Connect ran last.
    #[must_use]
    pub fn of_last_time(lost: Lost, copies: Vec<PathBuf>) -> Self {
        let text = match lost {
            Lost::Nothing => {
                "When Asya Connect ran last, it could not save the last changes to your vault in its \
                 file. Nothing is lost."
            }
            Lost::NotKnown => {
                "When Asya Connect ran last, it did not see whether the last change to your vault was \
                 saved. Look at what you changed last."
            }
            Lost::Certain => {
                "The last changes to your vault could not be saved when Asya Connect ran last, and are \
                 lost. Look at what you changed last."
            }
        };
        Self {
            // It was not written down what opened the vault's file then.
            same_password: copies.is_empty(),
            copies,
            ..Self::new(lost, text)
        }
    }

    /// Both, as one that nobody has read yet: no version is forgotten, and what is less sure never takes the
    /// place of what is certain.
    #[must_use]
    pub fn after(mut self, before: Option<Self>) -> Self {
        let Some(mut before) = before else {
            return self;
        };
        before.copies.retain(|copy| !self.copies.contains(copy));
        before.copies.append(&mut self.copies);
        self.copies = before.copies;
        self.same_password &= before.same_password;
        if before.lost > self.lost {
            (self.lost, self.text) = (before.lost, before.text);
        }
        self
    }

    /// What the user reads. With paths, which can hold the user's name: not for the log.
    #[must_use]
    pub fn words(&self) -> String {
        let names: Vec<String> = self.copies.iter().map(|path| quoted(path)).collect();
        let copies = match names.as_slice() {
            [] => return self.text.clone(),
            [one] => {
                let password = if self.same_password {
                    "the same password"
                } else {
                    "the password the vault had then"
                };
                format!(
                    "The vault with changes that its file doesn't have is kept as {one}. It opens with \
                     {password}."
                )
            }
            [many @ .., last] => format!(
                "Versions of the vault with changes that its file doesn't have are kept as {} and \
                 {last}. Each opens with the password the vault had then.",
                many.join(", ")
            ),
        };
        format!("{} {copies}", self.text)
    }
}

/// A file's path in a sentence.
fn quoted(path: &Path) -> String {
    isolate(&path.display().to_string())
}

/// Everything the interface shows of the vault.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultView {
    /// What it is now.
    pub state: VaultState,
    /// Why there is none, or why it cannot be read.
    pub trouble: Option<Problem>,
    /// Why it was locked, if it was since the start.
    pub locked: Option<LockReason>,
    /// After how long without use it locks.
    pub lock_after: Option<Duration>,
    /// How many things are being done with it.
    pub running: usize,
    /// How it can be opened.
    pub ways: Option<WaysIn>,
    /// What the settings show, while it is open.
    pub details: Option<OwnVaultDetails>,
    /// The conversation with a security key.
    pub key: KeyView,
    /// Changes that are not in the vault's file.
    pub loss: Option<Loss>,
    /// What an opening or a change has to tell, until it is dismissed.
    pub notices: Vec<String>,
    /// Older versions of the vault that still open with what was taken away.
    pub still_open: Vec<PathBuf>,
    /// Whether this computer has a credential store that could open the vault.
    pub credential_store: bool,
    /// The older versions beside the vault, the newest first, and what opens them.
    pub older: Vec<Older>,
    /// The credentials, by name, while it is open.
    pub credentials: Arc<Vec<CredentialInfo>>,
    /// The one that the editor looks at.
    pub facts: Option<Facts>,
    /// The name of the credential that was removed last, while it can be put back.
    pub removed: Option<String>,
    /// Where the private key is from that waits to be saved: its file's name, or that it was pasted.
    pub new_key: Option<String>,
    /// Its kind and its fingerprint; empty while they are not known.
    pub new_key_text: String,
    /// The file that was chosen for an export.
    pub export_to: Option<PathBuf>,
    /// The file that was chosen for an import.
    pub import_from: Option<PathBuf>,
    /// What was read from it.
    pub import: Option<Importing>,
    /// How many credentials the last import replaced, while they can be put back.
    pub replaced: usize,
}

impl VaultView {
    /// The vault is open no more: nothing of what is in it is shown, nor what belonged to work on it.
    pub fn shut(&mut self) {
        self.details = None;
        self.still_open = Vec::new();
        self.credentials = Arc::default();
        self.facts = None;
        self.removed = None;
        self.new_key = None;
        self.new_key_text = String::new();
        self.export_to = None;
        self.import_from = None;
        self.import = None;
        self.replaced = 0;
    }

    /// What the user has to know before this version is saved over the other one; empty when the two open
    /// with the same things.
    #[must_use]
    pub fn save_over_warning(&self) -> &'static str {
        match &self.details {
            Some(details) if details.changed_on_disk && details.ways_in_differ => SAVE_OVER_WARNING,
            _ => "",
        }
    }

    /// Why the vault is locked, in words.
    #[must_use]
    pub fn locked_text(&self) -> String {
        let why = match self.locked {
            Some(LockReason::Idle) => match self.lock_after {
                Some(after) => format!("Locked after {} without use.", minutes(after)),
                None => "Locked as it was not used.".to_owned(),
            },
            Some(LockReason::Session) => "Locked with the screen.".to_owned(),
            Some(LockReason::Asked) => "You locked it.".to_owned(),
            Some(LockReason::Failed) => "Locked after a mistake of Asya Connect.".to_owned(),
            _ => return String::new(),
        };
        format!("{why} Open sessions keep running.")
    }

    /// Why the user is asked whether they still know the password, while the vault is open; empty when they
    /// typed it, or nothing else opens the vault.
    #[must_use]
    pub fn password_reminder(&self) -> &'static str {
        match &self.details {
            Some(details) if details.password_confirmed => "",
            Some(details) if !details.security_keys.is_empty() => {
                "You haven't typed your vault's password since it was opened. If you lose this key, only \
                 the password opens the vault. Check that you still know it."
            }
            Some(details) if details.keyring => {
                "You haven't typed your vault's password since it was opened. If this computer loses its \
                 key for the vault, only the password opens it. Check that you still know it."
            }
            _ => "",
        }
    }
}

/// After a security key was removed: what Asya Connect cannot do for the user.
pub const KEY_REMOVED: &str = "If it is a phone, or was added on an older Windows, an entry for Asya Connect \
                               stays on it. Delete it there. It no longer opens this vault, but may still \
                               open older copies.";

/// The vault was locked before the credential store had its new key, which went with the lock.
pub const KEYRING_LOST: &str = "The vault was locked before this computer's credential store had its new \
                                key. Open the vault with its password, then turn automatic unlock on again.";

fn minutes(time: Duration) -> String {
    match time.as_secs().div_ceil(60) {
        1 => "1 minute".to_owned(),
        many => format!("{many} minutes"),
    }
}

fn file(file: VaultFile) -> &'static str {
    if matches!(file, VaultFile::Backup) {
        "the vault's backup"
    } else {
        "your vault"
    }
}

fn exposed(exposure: &Exposure) -> String {
    let what = match exposure.others {
        ByOthers::Read => "read",
        _ => "change",
    };
    let now = if exposure.closed {
        "It is yours alone now."
    } else {
        "It is yours alone after the next change."
    };
    format!(
        "Other users of this computer could {what} {} until now, and may have a copy. {now} If you \
         don't trust them, change the password.",
        file(exposure.file)
    )
}

fn kept(backup: &KeptBackup) -> Option<String> {
    // The user was told of this one when it was kept.
    if !backup.is_new {
        return None;
    }
    let why = match backup.reason {
        KeptReason::Newer => {
            "is newer than the vault, which may have been put back from an older copy"
        }
        KeptReason::OtherVault => "belongs to another vault",
        KeptReason::NewerFormat => "was written by a newer Asya Connect",
        _ => "can't be read",
    };
    Some(format!(
        "A backup beside your vault {why}. It was not overwritten, but kept as {}.",
        quoted(&backup.path)
    ))
}

/// The vault was made, and the credential store does not open it: why.
#[must_use]
pub fn keyring_not_turned_on(error: &OwnVaultError) -> String {
    format!(
        "Your vault was made. It doesn't open by itself yet. {}",
        Problem::of(error).text
    )
}

/// A backup that was moved aside when Asya Connect ran last, and nobody read it then.
#[must_use]
pub fn backup_of_last_time(path: &Path) -> String {
    format!(
        "When Asya Connect ran last, it found a backup beside your vault that may hold what the vault \
         doesn't. It was not overwritten, but kept as {}.",
        quoted(path)
    )
}

/// A backup that a save moved aside.
#[must_use]
pub fn backup_notices(backup: &KeptBackup) -> Vec<String> {
    let exposed = backup.exposed.as_ref().map(exposed);
    kept(backup).into_iter().chain(exposed).collect()
}

/// The backup that something which failed had moved aside before.
#[must_use]
pub fn failure_backup(error: &OwnVaultError) -> Option<&KeptBackup> {
    match error {
        OwnVaultError::NotSaved(failure) => failure.kept_backup.as_ref(),
        OwnVaultError::LeftOnKey(error) => failure_backup(error),
        _ => None,
    }
}

/// What something that failed tells beside its error.
#[must_use]
pub fn failure_notices(error: &OwnVaultError) -> Vec<String> {
    match error {
        OwnVaultError::NotSaved(failure) => {
            let backups = failure.kept_backup.iter().flat_map(backup_notices);
            let keyring = failure.keyring.as_ref().map(keyring_notice);
            backups.chain(keyring).collect()
        }
        OwnVaultError::LeftOnKey(error) => failure_notices(error),
        _ => Vec::new(),
    }
}

/// The credential store did not take what the vault asked for.
pub(crate) fn keyring_notice(error: &OwnVaultError) -> String {
    match error {
        OwnVaultError::Keyring(error @ SecretStoreError::OldRemains { .. }) => {
            sentence(&error.to_string())
        }
        OwnVaultError::Locked => KEYRING_LOST.to_owned(),
        error => format!(
            "This computer's credential store didn't take the change yet. {}",
            Problem::of(error).text
        ),
    }
}

/// What a change was about, as far as its words depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum About {
    /// What is in the vault.
    Contents,
    /// A way to open it was added or taken away.
    WayIn,
    /// Its password.
    Password,
}

/// What an opening tells the user beside that the vault is open.
#[must_use]
pub fn opening_notices(opened: &OwnVaultOpened) -> Vec<String> {
    let mut notices = Vec::new();
    if opened.recovery.is_some() {
        notices.push(
            "Your vault was damaged or missing and has been restored from its backup. Changes after \
             that are lost: look at what you changed last. A damaged file is kept."
                .to_owned(),
        );
    }
    notices.extend(opened.kept_backup.as_ref().and_then(kept));
    notices.extend(opened.exposed.iter().map(exposed));
    for error in [&opened.cleanup_error, &opened.retire_error]
        .into_iter()
        .flatten()
    {
        notices.push(format!(
            "The files beside your vault could not be put in order. {}",
            Problem::of_vault(error).text
        ));
    }
    notices
}

/// What a change tells beside that it was made.
#[must_use]
pub fn change_notices<T>(changed: &Changed<T>, about: About) -> Vec<String> {
    let mut notices = Vec::new();
    if let Some(failure) = &changed.unfinished {
        let what = match about {
            About::Password => {
                "Your new password counts, or may count already: keep the old one too until the vault is \
                 saved."
            }
            _ => "The change counts, or may count already, but saving it did not end well.",
        };
        notices.push(format!("{what} {}", Problem::of_vault(failure).text));
    } else if about != About::Contents && matches!(changed.saved, Saved::Unconfirmed) {
        notices.push(
            "Saved, but this disk doesn't say when a change is safe from a power cut. If the power \
             fails in the next seconds, the vault may open as before."
                .to_owned(),
        );
    }
    notices.extend(changed.kept_backup.iter().flat_map(backup_notices));
    notices.extend(changed.keyring.as_ref().map(keyring_notice));
    notices
}

#[cfg(test)]
mod tests {
    use std::io;

    use asya_connect_core::{IoStep, SecurityKeyId, SecurityKeyInfo};

    use super::*;

    #[test]
    fn a_failed_save_says_what_happened_and_that_it_is_not_over() {
        let changed = Problem::not_saved(&OwnVaultFailure::ChangedOnDisk);
        assert_eq!(changed.kind, "notSaved");
        assert!(changed.text.starts_with("Your last change isn't saved."));
        assert!(changed.text.contains("changed by something else"));
        // Trying again would not help.
        assert!(changed.text.contains("Save this version"));
        assert!(!changed.text.contains("tried again"));
        let full = Problem::not_saved(&OwnVaultFailure::OutOfMemory);
        assert!(full.text.contains("tried again"), "{}", full.text);
    }

    #[test]
    fn what_was_left_on_a_key_is_told_with_what_happened() {
        let of = |error| Problem::of(&OwnVaultError::LeftOnKey(Box::new(error)));
        let taken_out = of(OwnVaultError::SecurityKey(SecurityKeyError::TakenOut));
        assert_eq!(taken_out.kind, "leftOnKey");
        assert!(taken_out.text.starts_with("The key was taken out."));
        assert!(taken_out.text.contains("was left on the key"));
        // Giving it up is no failure; that something stays is said all the same.
        let given_up = of(OwnVaultError::Cancelled);
        assert!(given_up.text.starts_with("An entry for Asya Connect"));
    }

    #[test]
    fn a_short_password_says_how_long_it_has_to_be() {
        let short = OwnVaultFailure::PasswordTooShort { min: 8 };
        let problem = Problem::of(&OwnVaultError::Vault(short));
        assert_eq!(problem.kind, "passwordTooShort");
        assert_eq!(problem.text, "Use at least 8 characters.");
    }

    /// Only while something else opens the vault, and the password was not typed.
    #[test]
    fn a_password_that_may_be_forgotten_is_asked_about() {
        let reminder = |keyring, keys: usize, password_confirmed| {
            let key = |n| SecurityKeyInfo {
                id: SecurityKeyId::from_bytes([n; 16]),
                name: "Blue key".to_owned(),
                added: None,
            };
            let view = VaultView {
                details: Some(OwnVaultDetails {
                    keyring,
                    keyring_waits: false,
                    security_keys: (0..keys).map(|_| key(1)).collect(),
                    unsaved: false,
                    changed_on_disk: false,
                    ways_in_differ: false,
                    password_confirmed,
                }),
                ..VaultView::default()
            };
            view.password_reminder()
        };
        assert!(reminder(true, 1, false).contains("lose this key"));
        assert!(reminder(true, 0, false).contains("this computer loses"));
        assert_eq!(reminder(false, 0, false), "");
        assert_eq!(reminder(true, 1, true), "");
        assert_eq!(VaultView::default().password_reminder(), "");
    }

    #[test]
    fn saving_over_another_version_warns_only_when_it_opens_otherwise() {
        let warning = |changed_on_disk, ways_in_differ| {
            let view = VaultView {
                details: Some(OwnVaultDetails {
                    keyring: false,
                    keyring_waits: false,
                    security_keys: Vec::new(),
                    unsaved: true,
                    changed_on_disk,
                    ways_in_differ,
                    password_confirmed: true,
                }),
                ..VaultView::default()
            };
            view.save_over_warning()
        };
        assert!(warning(true, true).contains("would count again"));
        assert_eq!(warning(true, false), "");
        assert_eq!(warning(false, true), "");
    }

    /// `VaultError`'s own words leave out what the system said.
    #[test]
    fn what_the_disk_said_is_told() {
        let full = OwnVaultFailure::Io {
            step: IoStep::WriteTemp,
            source: io::Error::other("no space left"),
        };
        let loss = Loss::unsaved(&full, None, false);
        assert_eq!(loss.lost, Lost::Certain);
        assert!(
            loss.words()
                .contains("Writing a temporary file failed: no space left."),
            "{}",
            loss.words()
        );
    }

    /// The one thing the vault asks of a new password. It is not a wrong one.
    #[test]
    fn an_empty_password_has_a_word_of_its_own() {
        let problem = Problem::of(&OwnVaultError::Vault(OwnVaultFailure::EmptyPassword));
        assert_eq!(problem.kind, "emptyPassword");
    }

    #[test]
    fn a_cancelled_conversation_says_nothing() {
        let problem = Problem::of(&OwnVaultError::Cancelled);
        assert_eq!((problem.kind, problem.text.as_str()), ("cancelled", ""));
    }

    /// A conversation that ended for a good reason is no failure to read about.
    #[test]
    fn what_did_not_fail_has_no_words() {
        for (problem, kind) in [
            (Problem::replaced(), "replaced"),
            (Problem::opened_otherwise(), "openedOtherwise"),
        ] {
            assert_eq!((problem.kind, problem.text.as_str()), (kind, ""));
        }
    }

    /// What is not sure is not told as if it were.
    #[test]
    fn a_loss_is_as_sure_as_its_words() {
        let copy = PathBuf::from("vault.asyc.kept-1");
        let changed = OwnVaultFailure::ChangedOnDisk;
        for loss in [
            Loss::mistake(),
            Loss::not_known(),
            Loss::of_last_time(Lost::NotKnown, Vec::new()),
        ] {
            assert_eq!(loss.lost, Lost::NotKnown);
            for sure in ["is lost", "are lost"] {
                assert!(!loss.words().contains(sure), "{}", loss.words());
            }
        }
        for loss in [
            Loss::unsaved(&changed, None, false),
            Loss::of_last_time(Lost::Certain, Vec::new()),
        ] {
            assert_eq!(loss.lost, Lost::Certain);
            assert!(loss.words().contains("are lost"), "{}", loss.words());
        }
        for kept in [
            Loss::unsaved(&changed, Some(copy.clone()), false),
            Loss::unsaved(&changed, Some(copy.clone()), true),
            Loss::of_last_time(Lost::Nothing, vec![copy.clone()]),
        ] {
            assert_eq!(kept.lost, Lost::Nothing);
            let words = kept.words();
            assert!(words.contains("Nothing is lost."), "{words}");
            assert!(
                words.contains("\u{2068}vault.asyc.kept-1\u{2069}"),
                "{words}"
            );
        }
        // Said only when it is known.
        let opens = |loss: Loss| loss.words().ends_with("opens with the same password.");
        assert!(opens(Loss::unsaved(&changed, Some(copy.clone()), false)));
        let other = Loss::unsaved(&changed, Some(copy.clone()), true);
        assert!(!opens(other.clone()));
        assert!(!opens(Loss::not_known().after(Some(other))));
        assert!(!opens(Loss::of_last_time(Lost::Nothing, vec![copy])));
    }

    /// The user has one message to read, whatever happened before they did.
    #[test]
    fn an_unread_loss_takes_nothing_away() {
        let changed = OwnVaultFailure::ChangedOnDisk;
        let kept = |name: &str| Loss::unsaved(&changed, Some(PathBuf::from(name)), false);
        let certain = Loss::unsaved(&changed, None, false);

        let both = certain.clone().after(Some(kept("one")));
        assert_eq!(both.lost, Lost::Certain);
        assert_eq!(both.copies, [PathBuf::from("one")]);
        assert!(both.words().contains("are lost"));
        assert!(both.words().contains("one"));

        let later = Loss::not_known().after(Some(certain.clone()));
        assert_eq!(later, certain);
        // The newer words, of two that are as sure.
        let again = Loss::mistake().after(Some(Loss::not_known()));
        assert_eq!(again, Loss::mistake());

        let two = kept("two").after(Some(kept("one"))).after(None);
        assert_eq!(two.copies, [PathBuf::from("one"), PathBuf::from("two")]);
        assert!(two.words().contains("\u{2069} and \u{2068}two"));
        assert_eq!(kept("one").after(Some(kept("one"))).copies.len(), 1);
    }

    #[test]
    fn a_keys_name_cannot_turn_the_sentence_around() {
        let error = SecurityKeyError::AddedAlready {
            name: Some("Blue key".to_owned()),
        };
        assert_eq!(
            Problem::of(&OwnVaultError::SecurityKey(error)).text,
            "\u{2068}Blue key\u{2069} opens this vault already."
        );
    }

    /// Only where the sandbox is the reason: with the right given, what is missing is a key, or udev's rule.
    #[test]
    fn a_sandbox_that_hides_the_keys_is_told_with_its_command() {
        let of = |error, need| Problem::of_key(&OwnVaultError::SecurityKey(error), need);
        for error in [SecurityKeyError::NotFound, SecurityKeyError::NoAccess] {
            let problem = of(error, Some("flatpak override made-up"));
            assert_eq!(problem.kind, "keyNotAllowedByFlatpak");
            assert!(problem.text.contains("\nflatpak override made-up\n"));
            assert!(problem.text.contains("start Asya Connect again"));
        }
        assert_eq!(of(SecurityKeyError::NotFound, None).kind, "keyNotFound");
        assert_eq!(of(SecurityKeyError::NoAccess, None).kind, "keyNoAccess");
        assert_eq!(of(SecurityKeyError::InUse, Some("x")).kind, "keyInUse");
    }

    #[test]
    fn the_pin_is_asked_for_with_the_tries_that_are_left() {
        assert_eq!(KeyView::pin(None, 8, None).pin_trouble, "");
        assert_eq!(
            KeyView::pin(None, 5, Some(PinTrouble::Wrong)).pin_trouble,
            "The PIN is wrong. 5 tries left, then the key locks itself."
        );
        assert_eq!(
            KeyView::pin(None, 1, Some(PinTrouble::Wrong)).pin_trouble,
            "The PIN is wrong. 1 try left, then the key locks itself."
        );
        let named = KeyView::pin(Some("Made-up key"), 8, None);
        assert_eq!(named.calls_itself, "Made-up key");
        assert!(
            KeyView::pin(None, 5, Some(PinTrouble::TooShort(6)))
                .pin_trouble
                .contains("at least 6 characters")
        );
    }

    #[test]
    fn a_lock_says_why() {
        let mut view = VaultView {
            lock_after: Some(Duration::from_secs(900)),
            ..VaultView::default()
        };
        assert_eq!(view.locked_text(), "");
        view.locked = Some(LockReason::Idle);
        assert_eq!(
            view.locked_text(),
            "Locked after 15 minutes without use. Open sessions keep running."
        );
        view.locked = Some(LockReason::Session);
        assert!(view.locked_text().starts_with("Locked with the screen."));
    }

    #[test]
    fn a_change_tells_what_is_left_open() {
        let quiet = Changed {
            value: (),
            saved: Saved::Unconfirmed,
            unfinished: None,
            kept_backup: None,
            keyring: None,
        };
        // Of an ordinary change nobody needs to hear it.
        assert!(change_notices(&quiet, About::Contents).is_empty());
        assert_eq!(change_notices(&quiet, About::WayIn).len(), 1);
        let keyring = Changed {
            value: (),
            saved: Saved::Confirmed,
            unfinished: None,
            kept_backup: None,
            keyring: Some(OwnVaultError::Keyring(SecretStoreError::Dismissed)),
        };
        let told = change_notices(&keyring, About::WayIn);
        assert_eq!(told.len(), 1);
        assert!(told[0].contains("was not unlocked"), "{told:?}");
        let locked = Changed {
            keyring: Some(OwnVaultError::Locked),
            ..keyring
        };
        assert_eq!(change_notices(&locked, About::WayIn), [KEYRING_LOST]);
    }

    /// Nobody may throw the old password away yet.
    #[test]
    fn a_change_whose_save_did_not_end_well_counts_all_the_same() {
        let changed = Changed {
            value: (),
            saved: Saved::Unconfirmed,
            unfinished: Some(OwnVaultFailure::Io {
                step: IoStep::WriteTemp,
                source: io::Error::other("gone"),
            }),
            kept_backup: None,
            keyring: None,
        };
        let told = change_notices(&changed, About::Password);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("keep the old one too"));
        assert!(told[0].contains("gone."));
    }

    #[test]
    fn sentences_begin_and_end_like_one() {
        assert_eq!(sentence("the disk is full"), "The disk is full.");
        assert_eq!(sentence("Done."), "Done.");
        assert_eq!(sentence(""), "");
    }
}
