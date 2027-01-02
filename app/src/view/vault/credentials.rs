//! The credentials in the vault as the interface lists them, and an export of some: what is in one that was
//! read, what becomes of each, and the words for it (the board `credential-edit`). Never a secret.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use asya_connect_core::{
    CredentialInfo, Entry, EntryError, ExportError, Exported, ImportItem, Imported, Saved, Secret,
    SecretKind, Take, Taken,
};

use super::{OwnVaultError, OwnVaultFailure, Problem, isolate, quoted, sentence};

/// The word QML knows a kind of secret by, and what the user reads.
#[must_use]
pub fn kind(kind: SecretKind) -> (&'static str, &'static str) {
    match kind {
        SecretKind::Password => ("password", "Password"),
        SecretKind::SshKey => ("sshKey", "SSH key"),
        SecretKind::KeyPassphrase => ("keyPassphrase", "Key passphrase"),
        SecretKind::Token => ("token", "Token"),
        // Kinds added later.
        _ => ("other", "Other"),
    }
}

/// One row of the list of credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialRow {
    /// Its id as text, for an export.
    pub id: String,
    /// Its name, which every call about it takes.
    pub name: String,
    /// What kind of secret it has.
    pub kind: SecretKind,
    /// The user name; empty when there is none.
    pub user: String,
}

impl CredentialRow {
    /// Of a credential in the vault.
    #[must_use]
    pub fn of(info: &CredentialInfo) -> Self {
        Self {
            id: info.id.to_string(),
            name: info.name.clone(),
            kind: info.kind,
            user: info.user.clone().unwrap_or_default(),
        }
    }

    /// Whether the search for `text` finds it: in its name, its user name or its kind, in any case.
    #[must_use]
    pub fn is_found_by(&self, text: &str) -> bool {
        let text = text.trim().to_lowercase();
        [self.name.as_str(), self.user.as_str(), kind(self.kind).1]
            .iter()
            .any(|one| one.to_lowercase().contains(&text))
    }
}

/// What the editor shows of a credential beside its row. The secret itself never leaves the vault for it.
#[derive(Clone, PartialEq, Eq)]
pub struct Facts {
    /// Its name.
    pub name: String,
    /// The notes.
    pub notes: String,
    /// Where the key is that a passphrase opens, as the user wrote it.
    pub key_file: String,
    /// The public key, when it is known.
    pub public_key: String,
    /// Whether a key has a passphrase with it.
    pub has_passphrase: bool,
}

impl fmt::Debug for Facts {
    /// Without what the user wrote.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Facts").finish_non_exhaustive()
    }
}

impl Facts {
    /// Of an entry of the vault.
    #[must_use]
    pub fn of(entry: &Entry) -> Self {
        let mut facts = Self {
            name: entry.name().to_owned(),
            notes: entry.notes().to_owned(),
            key_file: String::new(),
            public_key: String::new(),
            has_passphrase: false,
        };
        match entry.secret() {
            Secret::SshKey {
                passphrase,
                public_key,
                ..
            } => {
                facts.has_passphrase = passphrase.is_some();
                facts.public_key = public_key.clone().unwrap_or_default();
            }
            Secret::KeyPassphrase { key_file, .. } => {
                facts.key_file = key_file.clone().unwrap_or_default();
            }
            _ => {}
        }
        facts
    }
}

/// An export that was read, and what becomes of each credential in it. It may be anybody's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Importing {
    items: Arc<Vec<ImportItem>>,
    /// One for each.
    takes: Vec<Take>,
}

/// One row of it. The names are somebody else's text.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportRow {
    /// Its place in the export.
    pub number: usize,
    /// Its name there.
    pub name: String,
    /// What kind of secret it has.
    pub kind: SecretKind,
    /// The user name; empty when there is none.
    pub user: String,
    /// Whether the vault has one of this name: `no`, `same`, or `other` when it is not the same.
    pub taken: &'static str,
    /// How that one is different, in words; empty otherwise.
    pub differs: String,
    /// What becomes of it: `leave`, `add` or `replace`.
    pub take: &'static str,
    /// The name it is added under, or would be.
    pub new_name: String,
    /// Why it cannot be taken over at all; empty when it can.
    pub problem: String,
}

fn differs(user: bool, secret: bool, notes: bool) -> String {
    let parts: Vec<&str> = [(user, "user name"), (secret, "secret"), (notes, "notes")]
        .into_iter()
        .filter_map(|(is, part)| is.then_some(part))
        .collect();
    let what = match parts.as_slice() {
        [] => return String::new(),
        [one] => (*one).to_owned(),
        [many @ .., last] => format!("{} and {last}", many.join(", ")),
    };
    format!("Yours has another {what}.")
}

impl Importing {
    /// What was read. Each is added, beside the vault's own where the name is taken, so that none of the
    /// user's is replaced and none of the file's left out unless they say so; what the vault has already is
    /// left.
    #[must_use]
    pub fn new(items: Vec<ImportItem>) -> Self {
        let takes = items
            .iter()
            .map(|item| match item.taken {
                _ if item.problem.is_some() => Take::Leave,
                Taken::Same => Take::Leave,
                Taken::No | Taken::Other { .. } => Take::As(item.free_name.clone()),
            })
            .collect();
        Self {
            items: Arc::new(items),
            takes,
        }
    }

    /// The user's answer for the one in `row`, by QML's word, with the name to add it under (empty: a free
    /// one). False when that cannot be: nothing is changed then.
    pub fn answer(&mut self, row: usize, word: &str, name: &str) -> bool {
        let (Some(item), Some(take)) = (self.items.get(row), self.takes.get_mut(row)) else {
            return false;
        };
        let name = name.trim();
        let answer = match word {
            "leave" => Take::Leave,
            "add" if item.problem.is_none() => Take::As(if name.is_empty() {
                item.free_name.clone()
            } else {
                name.to_owned()
            }),
            "replace" if item.problem.is_none() && matches!(item.taken, Taken::Other { .. }) => {
                Take::Replace
            }
            _ => return false,
        };
        *take = answer;
        true
    }

    /// The answers, for the vault.
    #[must_use]
    pub fn takes(&self) -> &[Take] {
        &self.takes
    }

    /// How many of the vault's own are replaced.
    #[must_use]
    pub fn replaces(&self) -> usize {
        self.takes
            .iter()
            .filter(|take| **take == Take::Replace)
            .count()
    }

    /// How many are taken over, those that replace one among them.
    #[must_use]
    pub fn taken(&self) -> usize {
        self.takes
            .iter()
            .filter(|take| **take != Take::Leave)
            .count()
    }

    /// What the list shows.
    #[must_use]
    pub fn rows(&self) -> Vec<ImportRow> {
        self.items
            .iter()
            .zip(&self.takes)
            .enumerate()
            .map(|(number, (item, take))| row(number, item, take))
            .collect()
    }
}

fn row(number: usize, item: &ImportItem, take: &Take) -> ImportRow {
    // A text that could not have been typed may hide or turn what stands beside it.
    let plain = |text: &str| match item.problem {
        Some(_) => text.escape_debug().to_string(),
        None => text.to_owned(),
    };
    let (taken, differs) = match item.taken {
        Taken::No => ("no", String::new()),
        Taken::Same => ("same", String::new()),
        Taken::Other {
            user,
            secret,
            notes,
        } => ("other", differs(user, secret, notes)),
    };
    let (take, new_name) = match take {
        Take::Leave => ("leave", &item.free_name),
        Take::As(name) => ("add", name),
        Take::Replace => ("replace", &item.free_name),
    };
    ImportRow {
        number,
        name: plain(&item.name),
        kind: item.kind,
        user: plain(item.user.as_deref().unwrap_or_default()),
        taken,
        differs,
        take,
        new_name: plain(new_name),
        problem: item.problem.as_ref().map(no_import).unwrap_or_default(),
    }
}

/// Why one of the file cannot be taken over, as short as a column of the list is.
fn no_import(problem: &EntryError) -> String {
    match problem {
        EntryError::InvalidName => "Its name has signs that can't be used.".to_owned(),
        other => sentence(&other.to_string()),
    }
}

fn credentials(count: usize) -> String {
    match count {
        1 => "1 credential".to_owned(),
        many => format!("{many} credentials"),
    }
}

/// What the user reads of an export that was written.
#[must_use]
pub fn exported_notice(exported: &Exported, to: &Path) -> String {
    let mut words = format!(
        "{} exported to {}.",
        credentials(exported.entries),
        quoted(to)
    );
    if exported.saved == Saved::Unconfirmed {
        words.push_str(" If it is on a memory stick, eject that before you pull it out.");
    }
    if !exported.private {
        words.push_str(
            " Others may be able to read this file, so only its password protects it. Delete it when you \
             don't need it any more.",
        );
    }
    words
}

/// What the user reads of an import that was done.
#[must_use]
pub fn imported_notice(imported: Imported) -> String {
    let Imported { added, replaced } = imported;
    match (added, replaced) {
        (added, 0) => format!("{} added to your vault.", credentials(added)),
        (0, replaced) => format!("{} replaced in your vault.", credentials(replaced)),
        (added, replaced) => format!(
            "{} added to your vault, {replaced} replaced.",
            credentials(added)
        ),
    }
}

/// What the user reads when an import was undone. Those that it added stay.
#[must_use]
pub fn put_back_notice(count: usize) -> String {
    let have = if count == 1 { "has" } else { "have" };
    format!("{} {have} again what was there before.", credentials(count))
}

/// The words for an export that did not go.
#[must_use]
pub fn of_export(error: &ExportError) -> Problem {
    match error {
        ExportError::WrongPassword => Problem::new(
            "wrongExportPassword",
            "This is not the password of this file.",
        ),
        ExportError::NotAnExport | ExportError::Damaged(_) => {
            Problem::new("badExport", sentence(&error.to_string()))
        }
        ExportError::UnsupportedVersion { .. } => Problem::new(
            "newer",
            "This file was written by a newer Asya Connect. Update Asya Connect to read it.",
        ),
        ExportError::Nothing => Problem::nothing_chosen(),
        ExportError::VaultsPlace => Problem::new("vaultsPlace", sentence(&error.to_string())),
        // What the system said is not part of the error's own words.
        ExportError::File { source, .. } => {
            Problem::new("disk", sentence(&format!("{error}: {source}")))
        }
        ExportError::Vault(failure) => Problem::of_vault(failure),
        other => Problem::new("failed", sentence(&other.to_string())),
    }
}

impl Problem {
    /// No credential was chosen for an export or an import.
    #[must_use]
    pub fn nothing_chosen() -> Self {
        Self::new("nothingChosen", "No credential is chosen.")
    }

    /// No older version of the vault was chosen.
    #[must_use]
    pub fn nothing_to_delete() -> Self {
        Self::new("nothingChosen", "No copy is chosen.")
    }

    /// The list on the screen is an old one.
    #[must_use]
    pub fn no_such_credential() -> Self {
        Self::new("noCredential", "No credential has this name.")
    }

    /// A call for a file that was not chosen before.
    #[must_use]
    pub fn no_file() -> Self {
        Self::new("noFile", "Choose the file first.")
    }

    /// The system's file dialog did not open, and why.
    #[must_use]
    pub fn no_dialog(why: &str) -> Self {
        Self::new("dialog", sentence(why))
    }

    /// Another file dialog is open.
    #[must_use]
    pub fn dialog_open() -> Self {
        Self::new(
            "dialogOpen",
            "Another file dialog is open. Close that one first.",
        )
    }

    /// The user closed a dialog. Nothing failed.
    #[must_use]
    pub fn cancelled() -> Self {
        Self::new("cancelled", "")
    }

    /// An SSH key is to be saved, and none was chosen or pasted.
    #[must_use]
    pub fn no_key() -> Self {
        Self::new("noKey", "Choose the private key's file, or paste the key.")
    }

    /// What was chosen or pasted as one is something else.
    #[must_use]
    pub fn not_a_private_key() -> Self {
        Self::new(
            "notAPrivateKey",
            "This isn't a private key. Did you choose the .pub file?",
        )
    }

    /// The passphrase that was typed for a private key is another one's.
    #[must_use]
    pub fn wrong_passphrase() -> Self {
        Self::new("wrongPassphrase", "This passphrase doesn't open the key.")
    }

    /// The one that was chosen is another kind than any the vault has.
    #[must_use]
    pub fn no_such_kind() -> Self {
        Self::new(
            "failed",
            "Asya Connect doesn't know this kind of credential.",
        )
    }

    /// A file that the user chose cannot be read, and why.
    #[must_use]
    pub fn file_unreadable(why: &str) -> Self {
        Self::new("disk", sentence(why))
    }

    /// [`Problem::of`] for an import: the vault, or the export that was read, is another by now.
    #[must_use]
    pub fn of_import(error: &OwnVaultError) -> Self {
        Self::unless_gone(
            error,
            Self::new(
                "outdatedImport",
                "Your vault has changed since the file was read. Read the file again. Nothing was imported.",
            ),
        )
    }

    /// [`Problem::of`] for an Undo.
    #[must_use]
    pub fn of_undo(error: &OwnVaultError) -> Self {
        let gone = Self::new("nothingToUndo", "There is nothing to put back any more.");
        Self::unless_gone(error, gone)
    }

    fn unless_gone(error: &OwnVaultError, gone: Self) -> Self {
        match error {
            OwnVaultError::Vault(OwnVaultFailure::Entry(EntryError::NotFound)) => gone,
            error => Self::of(error),
        }
    }
}

/// The words for what is wrong with a credential.
pub(super) fn of_entry(error: &EntryError) -> Problem {
    match error {
        EntryError::NotFound => Problem::no_such_credential(),
        EntryError::DuplicateName => Problem::new(
            "credentialName",
            "You have another credential of this name already.",
        ),
        EntryError::InvalidName => Problem::new("credentialName", sentence(&error.to_string())),
        EntryError::TooManyEntries { .. } => Problem::new("full", sentence(&error.to_string())),
        other => Problem::new("credentialField", sentence(&other.to_string())),
    }
}

/// What the user reads once a credential was removed, while it can be put back.
#[must_use]
pub fn removed_text(name: &str) -> String {
    format!("{} was deleted.", isolate(name))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use super::*;

    fn item(name: &str, taken: Taken, problem: Option<EntryError>) -> ImportItem {
        ImportItem {
            name: name.to_owned(),
            kind: SecretKind::Password,
            user: Some("operator".to_owned()),
            taken,
            free_name: match taken {
                Taken::No => name.to_owned(),
                _ => format!("{name} (2)"),
            },
            problem,
        }
    }

    const OTHER: Taken = Taken::Other {
        user: true,
        secret: true,
        notes: false,
    };

    #[test]
    fn a_search_finds_names_users_and_kinds() {
        let row = CredentialRow {
            id: "1".to_owned(),
            name: "Team-Deploy".to_owned(),
            kind: SecretKind::SshKey,
            user: "operator".to_owned(),
        };
        for text in ["", "  ", "deploy", "TEAM", " oper ", "ssh"] {
            assert!(row.is_found_by(text), "{text:?}");
        }
        assert!(!row.is_found_by("token"));
    }

    #[test]
    fn nothing_is_replaced_unless_the_user_says_so() {
        let mut importing = Importing::new(vec![
            item("new", Taken::No, None),
            item("same", Taken::Same, None),
            item("other", OTHER, None),
            item("bad\u{202e}", Taken::No, Some(EntryError::InvalidName)),
        ]);
        assert_eq!(
            importing.takes(),
            [
                Take::As("new".to_owned()),
                Take::Leave,
                Take::As("other (2)".to_owned()),
                Take::Leave,
            ]
        );
        assert_eq!((importing.taken(), importing.replaces()), (2, 0));

        // Only what the vault has can be replaced, and only by another.
        assert!(!importing.answer(0, "replace", ""));
        assert!(!importing.answer(1, "replace", ""));
        assert!(importing.answer(2, "replace", ""));
        assert!(!importing.answer(3, "add", "better name"));
        assert!(!importing.answer(4, "leave", ""));
        assert!(!importing.answer(0, "made up", ""));
        assert_eq!(importing.replaces(), 1);
        assert!(importing.answer(0, "add", " another "));
        assert_eq!(importing.takes()[0], Take::As("another".to_owned()));
        assert!(importing.answer(0, "leave", "") && importing.answer(2, "leave", ""));
        assert!(importing.taken() == 0);
    }

    #[test]
    fn a_row_says_what_is_different_and_hides_nothing() {
        let importing = Importing::new(vec![
            item("other", OTHER, None),
            item("bad\u{202e}", Taken::No, Some(EntryError::InvalidName)),
        ]);
        let rows = importing.rows();
        assert_eq!(rows[0].differs, "Yours has another user name and secret.");
        assert_eq!((rows[0].taken, rows[0].take), ("other", "add"));
        assert_eq!(rows[0].new_name, "other (2)");
        assert_eq!(rows[0].problem, "");
        assert_eq!(rows[1].name, "bad\\u{202e}");
        assert_eq!(rows[1].problem, "Its name has signs that can't be used.");
        assert_eq!(
            differs(true, true, true),
            "Yours has another user name, secret and notes."
        );
    }

    #[test]
    fn an_export_that_others_can_read_says_so() {
        let to = PathBuf::from("made-up");
        let exported = |entries, saved, private| {
            let exported = Exported {
                entries,
                saved,
                private,
            };
            exported_notice(&exported, &to)
        };
        assert_eq!(
            exported(1, Saved::Confirmed, true),
            "1 credential exported to \u{2068}made-up\u{2069}."
        );
        let told = exported(3, Saved::Unconfirmed, false);
        assert!(told.starts_with("3 credentials"));
        assert!(told.contains("eject") && told.contains("only its password protects it"));
    }

    #[test]
    fn an_import_says_what_it_did() {
        let told = |added, replaced| imported_notice(Imported { added, replaced });
        assert_eq!(told(1, 0), "1 credential added to your vault.");
        assert_eq!(told(0, 2), "2 credentials replaced in your vault.");
        assert_eq!(told(3, 1), "3 credentials added to your vault, 1 replaced.");
        assert_eq!(
            put_back_notice(1),
            "1 credential has again what was there before."
        );
    }

    /// The same error is about a name, an export that was read before, or an Undo that is over.
    #[test]
    fn what_is_gone_is_told_as_what_it_was() {
        let gone = OwnVaultError::Vault(OwnVaultFailure::Entry(EntryError::NotFound));
        assert_eq!(Problem::of(&gone).kind, "noCredential");
        assert_eq!(Problem::of_import(&gone).kind, "outdatedImport");
        assert_eq!(Problem::of_undo(&gone).kind, "nothingToUndo");
        let taken = OwnVaultError::Vault(OwnVaultFailure::Entry(EntryError::DuplicateName));
        for problem in [Problem::of_import(&taken), Problem::of_undo(&taken)] {
            assert_eq!(problem.kind, "credentialName");
        }
    }

    #[test]
    fn the_files_password_is_not_taken_for_the_vaults() {
        let of = |error: ExportError| Problem::of(&OwnVaultError::from(error));
        assert_eq!(of(ExportError::WrongPassword).kind, "wrongExportPassword");
        let vaults = ExportError::Vault(OwnVaultFailure::WrongPassword);
        assert_eq!(of(vaults).kind, "wrongPassword");
        assert_eq!(of(ExportError::Nothing).kind, "nothingChosen");
        let full = of(ExportError::File {
            writing: true,
            source: io::Error::other("no space left"),
        });
        assert_eq!(full.text, "The file could not be written: no space left.");
    }
}
