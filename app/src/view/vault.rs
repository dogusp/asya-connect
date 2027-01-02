//! The user's own vault as the interface shows it: its state, the ways to open it, a conversation with a
//! security key, and the words for what went wrong (the boards `security-key` and `vault-trouble`). Never
//! a secret: what is typed goes the other way (`crate::bridge::typed`).

use std::path::PathBuf;
use std::time::Duration;

use asya_connect_core::{
    ByOthers, Changed, EntryError, Exposure, KeptBackup, KeptReason, KeyStep, LockReason,
    OwnVaultDetails, OwnVaultError, OwnVaultFailure, OwnVaultOpened, PinTrouble, Saved,
    SecretStoreError, SecurityKeyError, VaultFile, WaysIn,
};

use super::message::isolate;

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
    /// Another password.
    ChangePassword,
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
}

impl Action {
    /// The word QML knows it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Open => "open",
            Self::Save => "save",
            Self::ChangePassword => "changePassword",
            Self::TurnOnKeyring => "turnOnKeyring",
            Self::TurnOffKeyring => "turnOffKeyring",
            Self::RetryKeyring => "retryKeyring",
            Self::AddKey => "addKey",
            Self::RenameKey => "renameKey",
            Self::RemoveKey => "removeKey",
            Self::RemoveCopies => "removeCopies",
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
            OwnVaultError::NotSaved(failure) => Self::new(
                "notSaved",
                format!(
                    "Your last change isn't saved. {} It is tried again with the next change, and \
                     when the vault locks.",
                    Self::of_vault(failure).text
                ),
            ),
            OwnVaultError::Vault(failure) => Self::of_vault(failure),
            OwnVaultError::Keyring(error) => Self::new("keyring", sentence(&error.to_string())),
            OwnVaultError::KeyringHasNoKey => Self::new(
                "keyringLostKey",
                "This computer's credential store has no key for the vault any more. Open the vault \
                 with its password, then turn automatic unlock on again.",
            ),
            OwnVaultError::SecurityKey(error) => of_security_key(error),
            _ => Self::new("failed", "This failed inside Asya Connect."),
        }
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
            F::Entry(EntryError::NotFound) => {
                Self::new("noCredential", "No credential has this name.")
            }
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
fn sentence(words: &str) -> String {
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

    /// The key asks for its PIN.
    #[must_use]
    pub fn pin(tries_left: u32, trouble: Option<PinTrouble>) -> Self {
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
        }
    }
}

/// Changes of the vault that were not saved. Told until the user has seen it, also after a new start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loss {
    /// Whether it is sure that something was lost. If not, nobody saw what became of it.
    pub certain: bool,
    /// What the user reads.
    pub text: String,
}

impl Loss {
    /// The vault was locked, and saving its changes failed once more.
    #[must_use]
    pub fn unsaved(failure: &OwnVaultFailure) -> Self {
        Self {
            certain: true,
            text: format!(
                "The last changes to your vault could not be saved and are lost. {} The vault is as it \
                 was last saved: look at what you changed last.",
                Problem::of_vault(failure).text
            ),
        }
    }

    /// A mistake of ours ended it.
    #[must_use]
    pub fn mistake() -> Self {
        Self {
            certain: false,
            text:
                "Asya Connect made a mistake with your vault and locked it. What was not saved is \
                   lost; the vault is as it was last saved. Look at what you changed last."
                    .to_owned(),
        }
    }

    /// The disk did not answer before Asya Connect had to end.
    #[must_use]
    pub fn not_known() -> Self {
        Self {
            certain: false,
            text:
                "Asya Connect had to close before it saw whether the last change to your vault was \
                   saved. Look at what you changed last."
                    .to_owned(),
        }
    }

    /// It happened when Asya Connect ran last.
    #[must_use]
    pub fn of_last_time(certain: bool) -> Self {
        let text = if certain {
            "The last changes to your vault could not be saved when Asya Connect ran last, and are \
             lost. Look at what you changed last."
        } else {
            "When Asya Connect ran last, it did not see whether the last change to your vault was \
             saved. Look at what you changed last."
        };
        Self {
            certain,
            text: text.to_owned(),
        }
    }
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
    /// Changes that were lost.
    pub loss: Option<Loss>,
    /// What an opening or a change has to tell, until it is dismissed.
    pub notices: Vec<String>,
    /// Older versions of the vault that still open with what was taken away.
    pub still_open: Vec<PathBuf>,
}

impl VaultView {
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
}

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
        isolate(&backup.path.display().to_string())
    ))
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

/// What a change that was saved tells. `way_in`: it took away or added a way to open the vault.
#[must_use]
pub fn change_notices<T>(changed: &Changed<T>, way_in: bool) -> Vec<String> {
    let mut notices = Vec::new();
    if way_in && matches!(changed.saved, Saved::Unconfirmed) {
        notices.push(
            "Saved, but this disk doesn't say when a change is safe from a power cut. If the power \
             fails in the next seconds, the vault may open as before."
                .to_owned(),
        );
    }
    if let Some(backup) = &changed.kept_backup {
        notices.extend(kept(backup));
        notices.extend(backup.exposed.as_ref().map(exposed));
    }
    match &changed.keyring {
        None => {}
        Some(OwnVaultError::Keyring(error @ SecretStoreError::OldRemains { .. })) => {
            notices.push(sentence(&error.to_string()));
        }
        Some(error) => notices.push(format!(
            "The vault is saved, but this computer's credential store didn't take the change yet. {}",
            Problem::of(error).text
        )),
    }
    notices
}

#[cfg(test)]
mod tests {
    use std::io;

    use asya_connect_core::IoStep;

    use super::*;

    #[test]
    fn a_failed_save_says_what_happened_and_that_it_is_not_over() {
        let problem = Problem::of(&OwnVaultError::NotSaved(OwnVaultFailure::ChangedOnDisk));
        assert_eq!(problem.kind, "notSaved");
        assert!(problem.text.starts_with("Your last change isn't saved."));
        assert!(problem.text.contains("changed by something else"));
    }

    /// `VaultError`'s own words leave out what the system said.
    #[test]
    fn what_the_disk_said_is_told() {
        let full = OwnVaultFailure::Io {
            step: IoStep::WriteTemp,
            source: io::Error::other("no space left"),
        };
        let loss = Loss::unsaved(&full);
        assert!(loss.certain);
        assert!(
            loss.text
                .contains("Writing a temporary file failed: no space left."),
            "{}",
            loss.text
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

    #[test]
    fn the_pin_is_asked_for_with_the_tries_that_are_left() {
        assert_eq!(KeyView::pin(8, None).pin_trouble, "");
        assert_eq!(
            KeyView::pin(5, Some(PinTrouble::Wrong)).pin_trouble,
            "The PIN is wrong. 5 tries left, then the key locks itself."
        );
        assert_eq!(
            KeyView::pin(1, Some(PinTrouble::Wrong)).pin_trouble,
            "The PIN is wrong. 1 try left, then the key locks itself."
        );
        assert!(
            KeyView::pin(5, Some(PinTrouble::TooShort(6)))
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
            kept_backup: None,
            keyring: None,
        };
        // Of an ordinary change nobody needs to hear it.
        assert!(change_notices(&quiet, false).is_empty());
        assert_eq!(change_notices(&quiet, true).len(), 1);
        let keyring = Changed {
            value: (),
            saved: Saved::Confirmed,
            kept_backup: None,
            keyring: Some(OwnVaultError::Keyring(SecretStoreError::Dismissed)),
        };
        let told = change_notices(&keyring, true);
        assert_eq!(told.len(), 1);
        assert!(told[0].contains("was not unlocked"), "{told:?}");
    }

    #[test]
    fn sentences_begin_and_end_like_one() {
        assert_eq!(sentence("the disk is full"), "The disk is full.");
        assert_eq!(sentence("Done."), "Done.");
        assert_eq!(sentence(""), "");
    }
}
