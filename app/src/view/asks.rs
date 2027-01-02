//! Which dialog the vault itself asks for, and the words of the dialogs that depend on what happened
//! (boards `unlock`, `security-key`, `vault-trouble`, `vault-copies`). The dialogs of the settings are opened
//! by the user, and have their words in QML.

use super::vault::{Action, VaultState};

/// What the vault asks the user for, as the word QML shows a dialog by: `create`, `unlock`, `trouble`,
/// `changedOnDisk`, `stillOpen`, `saveUnknown`, or empty. The dialog can be put away; it comes again when
/// the word changes, or when the user presses the vault's button.
///
/// What may lose something comes first: a version that another program put in the vault's place, before the
/// older copies, before a change that is tried again by itself.
#[must_use]
pub fn vault_asks(
    state: &str,
    changed_on_disk: bool,
    still_open: bool,
    unsaved: bool,
) -> &'static str {
    let is = |it: VaultState| it.word() == state;
    if is(VaultState::Missing) {
        "create"
    } else if is(VaultState::Locked) {
        "unlock"
    } else if is(VaultState::Broken) || is(VaultState::Unavailable) {
        "trouble"
    } else if !is(VaultState::Open) {
        ""
    } else if changed_on_disk {
        "changedOnDisk"
    } else if still_open {
        "stillOpen"
    } else if unsaved {
        "saveUnknown"
    } else {
        ""
    }
}

/// The state of the vault in the status bar.
#[must_use]
pub fn status(state: &str, unsaved: bool) -> &'static str {
    let is = |it: VaultState| it.word() == state;
    if is(VaultState::Open) && unsaved {
        "Vault not saved"
    } else if is(VaultState::Open) {
        "Vault unlocked"
    } else if is(VaultState::Locked) || is(VaultState::Locking) {
        "Vault locked"
    } else if is(VaultState::Missing) {
        "No vault yet"
    } else if is(VaultState::Broken) || is(VaultState::Unavailable) {
        "No vault"
    } else {
        ""
    }
}

/// A vault that can't be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trouble {
    /// The headline.
    pub title: &'static str,
    /// `neg` or `warn`, the colour of its icon.
    pub tone: &'static str,
    /// Whether another try may go without a new version or another file.
    pub again: bool,
}

/// The headline for a [`Problem`](super::vault::Problem) of this kind that keeps the vault shut.
#[must_use]
pub fn trouble(kind: &str) -> Trouble {
    let (title, tone, again) = match kind {
        "damaged" => ("Your vault can't be read", "neg", false),
        "disk" => ("Your vault can't be read", "neg", true),
        "newer" => (
            "This vault was saved by a newer Asya Connect",
            "warn",
            false,
        ),
        "inUse" => ("Your vault is open elsewhere", "warn", true),
        "folder" => ("The vault's folder isn't private", "neg", true),
        "memory" => ("Not enough memory to open the vault", "warn", true),
        "unavailable" => ("There is no place for a vault", "warn", false),
        _ => ("The vault can't be opened", "neg", true),
    };
    Trouble { title, tone, again }
}

/// Whether what kept the vault from opening is no fault of what was typed, so that it takes the place of
/// the unlock dialog.
#[must_use]
pub fn is_trouble(kind: &str) -> bool {
    matches!(
        kind,
        "damaged" | "disk" | "newer" | "inUse" | "folder" | "memory" | "unavailable" | "failed"
    )
}

/// The headline and the sentence of a step with a security key. `said` is what the vault's conversation
/// says is to be done, `action` what it is for.
#[must_use]
pub fn key_step(stage: &str, action: &str, said: &str) -> (String, &'static str) {
    let adds = action == Action::AddKey.word();
    let resets = action == Action::ResetPassword.word();
    match stage {
        "systemWindow" => (
            if adds {
                "Add a security key"
            } else if resets {
                "Set a new vault password"
            } else {
                "Unlock with a security key"
            }
            .to_owned(),
            "Follow Windows' window.",
        ),
        "choose" => (said.to_owned(), "Several keys are in this computer."),
        "touchToAdd" => (
            said.to_owned(),
            "It makes an entry for this vault. One more touch follows.",
        ),
        "touch" if adds => (
            "Touch it once more".to_owned(),
            "So the key can make the secret that opens the vault.",
        ),
        // The name of the key belongs to unlocking; here the vault is open.
        "touch" if resets => (
            "Touch your key once more".to_owned(),
            "It allows the new password.",
        ),
        _ => (said.to_owned(), ""),
    }
}

/// Whether the same conversation with a security key can be begun anew after it ended with this kind.
#[must_use]
pub fn key_again(kind: &str) -> bool {
    matches!(
        kind,
        "keyNotFound"
            | "keyNotOfVault"
            | "keyTakeOut"
            | "keyNotTouched"
            | "keyNoPinGiven"
            | "keyTakenOut"
            | "keyInUse"
            | "keyRefused"
            | "keyFailed"
            | "securityKey"
    )
}

/// What a notice of the vault offers to do, as the button's words and the word QML knows it by: another try
/// with the credential store, what an import replaced (`replaced` of them) put back, or nothing.
#[must_use]
pub fn notice_offer(notice: &str, replaced: usize) -> Option<(&'static str, &'static str)> {
    if notice.starts_with("This computer's credential store didn't take the change yet.") {
        Some(("Try again", Action::RetryKeyring.word()))
    } else if replaced > 0 && notice.ends_with(" replaced.") {
        Some((
            if replaced == 1 {
                "Put the replaced one back"
            } else {
                "Put the replaced ones back"
            },
            Action::UndoImport.word(),
        ))
    } else if replaced > 0 && notice.ends_with(" replaced in your vault.") {
        Some(("Put back what was there", Action::UndoImport.word()))
    } else {
        None
    }
}

/// Whether `kind` is about the security key: it is then said in the place of the key's steps, and not at a
/// field.
#[must_use]
pub fn is_about_key(kind: &str) -> bool {
    matches!(kind, "securityKey" | "leftOnKey")
        || (kind.starts_with("key") && !kind.starts_with("keyring"))
}

/// The headline and the text of the question while a change is not in the vault's file. `action` is what was
/// done last. `problem` is why it was not saved; empty when nobody can see whether it was.
#[must_use]
pub fn not_saved(action: &str, problem: &str) -> (&'static str, String) {
    if !problem.is_empty() {
        return ("Your vault isn't saved", problem.to_owned());
    }
    let passwords = [Action::ChangePassword, Action::ResetPassword];
    let text = if passwords.iter().any(|one| one.word() == action) {
        "Its disk didn't answer. Until it is saved again, the new password or the old one may open it, so \
         remember both."
    } else {
        "Its disk didn't answer. Your change is still here. Save again when the disk is back, and before \
         you close Asya Connect."
    };
    (
        "It isn't clear whether your vault was saved",
        text.to_owned(),
    )
}

/// The command that makes `folder` the user's alone, for a shell.
#[must_use]
pub fn make_private(folder: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@".contains(c);
    if !folder.is_empty() && !folder.starts_with('-') && folder.chars().all(plain) {
        format!("chmod 700 {folder}")
    } else {
        format!("chmod 700 -- '{}'", folder.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vault_asks_for_what_matters_most() {
        let word = VaultState::word;
        let asks = |state| vault_asks(word(state), true, true, true);
        assert_eq!(asks(VaultState::Missing), "create");
        assert_eq!(asks(VaultState::Locked), "unlock");
        assert_eq!(asks(VaultState::Broken), "trouble");
        assert_eq!(asks(VaultState::Unavailable), "trouble");
        assert_eq!(asks(VaultState::Reading), "");
        assert_eq!(asks(VaultState::Locking), "");
        let open = |changed, copies, unsaved| vault_asks("open", changed, copies, unsaved);
        assert_eq!(open(true, true, true), "changedOnDisk");
        assert_eq!(open(false, true, true), "stillOpen");
        assert_eq!(open(false, false, true), "saveUnknown");
        assert_eq!(open(false, false, false), "");
    }

    #[test]
    fn every_state_but_reading_has_words_in_the_status_bar() {
        use VaultState as S;
        for state in [
            S::Unavailable,
            S::Missing,
            S::Locked,
            S::Open,
            S::Locking,
            S::Broken,
        ] {
            assert!(!status(state.word(), false).is_empty(), "{state:?}");
        }
        assert_eq!(status(S::Reading.word(), true), "");
        assert_eq!(status(S::Open.word(), true), "Vault not saved");
        assert_eq!(status(S::Locked.word(), true), "Vault locked");
    }

    #[test]
    fn a_wrong_password_is_no_trouble_of_the_vault() {
        for typed in [
            "wrongPassword",
            "emptyPassword",
            "notText",
            "cancelled",
            "keyNotFound",
            "",
        ] {
            assert!(!is_trouble(typed), "{typed}");
        }
        for kind in ["damaged", "inUse", "memory", "folder", "newer", "disk"] {
            assert!(is_trouble(kind), "{kind}");
        }
        // Another try opens no damaged file, and no newer one.
        assert!(!trouble("damaged").again && !trouble("newer").again);
        assert!(trouble("inUse").again && trouble("memory").again);
        assert_eq!(trouble("something new").title, "The vault can't be opened");
    }

    #[test]
    fn a_step_says_what_it_is_for() {
        let step = |stage, action: Action| key_step(stage, action.word(), "Touch Blue to unlock");
        assert_eq!(
            step("touch", Action::Open),
            ("Touch Blue to unlock".to_owned(), "")
        );
        assert_eq!(step("touch", Action::AddKey).0, "Touch it once more");
        assert_eq!(
            step("touch", Action::ResetPassword).1,
            "It allows the new password."
        );
        assert_eq!(
            step("systemWindow", Action::Open).0,
            "Unlock with a security key"
        );
        assert_eq!(step("systemWindow", Action::AddKey).0, "Add a security key");
        assert!(key_again("keyNotTouched"));
        assert!(!key_again("keyLocked") && !key_again("keyNotAllowedByFlatpak"));
    }

    /// The notices are those that the vault really gives.
    #[test]
    fn a_notice_offers_what_can_be_done_about_it() {
        use asya_connect_core::{Imported, OwnVaultError};

        use crate::view::vault::credentials::imported_notice;
        use crate::view::vault::keyring_notice;

        let told = |added, replaced| imported_notice(Imported { added, replaced });
        let offer = |notice: &str, replaced| notice_offer(notice, replaced).map(|offer| offer.1);
        assert_eq!(offer(&told(2, 1), 1), Some("undoImport"));
        assert_eq!(offer(&told(0, 2), 2), Some("undoImport"));
        assert_eq!(offer(&told(3, 0), 0), None);
        // They can be put back no more.
        assert_eq!(offer(&told(2, 1), 0), None);
        let waits = keyring_notice(&OwnVaultError::Closed);
        assert_eq!(offer(&waits, 0), Some("retryKeyring"));
    }

    #[test]
    fn a_problem_of_the_key_is_told_from_one_of_the_keyring() {
        for kind in ["keyNotFound", "keyNotAllowedByFlatpak", "securityKey"] {
            assert!(is_about_key(kind), "{kind}");
        }
        for kind in ["keyringLostKey", "keyring", "wrongPassword", "name", ""] {
            assert!(!is_about_key(kind), "{kind}");
        }
    }

    #[test]
    fn what_was_not_saved_says_which_password_counts() {
        let (title, text) = not_saved("changePassword", "");
        assert!(title.starts_with("It isn't clear"));
        assert!(text.ends_with("remember both."));
        assert!(!not_saved("addCredential", "").1.contains("remember both"));
        // What is known is not said to be unclear.
        let known = not_saved("changePassword", "The disk is full.");
        assert_eq!(
            known,
            ("Your vault isn't saved", "The disk is full.".to_owned())
        );
    }

    #[test]
    fn a_command_has_the_folder_as_one_word() {
        assert_eq!(make_private("/made-up/asya"), "chmod 700 /made-up/asya");
        assert_eq!(
            make_private("/made up/it's"),
            r"chmod 700 -- '/made up/it'\''s'"
        );
        assert_eq!(make_private("-R"), "chmod 700 -- '-R'");
        assert_eq!(make_private("/a$(b)"), "chmod 700 -- '/a$(b)'");
    }
}
