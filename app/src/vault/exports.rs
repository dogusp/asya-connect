//! An encrypted file of credentials, written and read. Where it is, only the user says, in the system's
//! dialog. In it may be anybody's text, and nothing of it gets into the vault before the user said what
//! becomes of each.
//!
//! The file is chosen first and the passwords are given after that, so that none waits in memory for as
//! long as a dialog is open.

use std::collections::BTreeSet;
use std::path::PathBuf;

use asya_connect_core::{Changed, EntryError, OwnVaultError, OwnVaultFailure, SecretString};
use asya_connect_platform::values::{ChooserKind, FileChooserRequest, ParentWindow, ValueError};

use super::{Keeper, Request};
use crate::desktop::{Choice, FileDialogs};
use crate::view::vault::credentials::{
    Importing, exported_notice, imported_notice, put_back_notice,
};
use crate::view::vault::{About, Action, Problem};

/// The name an export has unless the user gives it another.
const SUGGESTED: &str = "Asya Connect credentials";

/// The change is made, in the vault's file or only in memory.
pub(super) fn was_done<T>(result: &Result<T, OwnVaultError>) -> bool {
    matches!(result, Ok(_) | Err(OwnVaultError::NotSaved(_)))
}

/// What it was about is not there any more.
pub(super) fn is_gone<T>(result: &Result<T, OwnVaultError>) -> bool {
    matches!(
        result,
        Err(OwnVaultError::Vault(OwnVaultFailure::Entry(
            EntryError::NotFound
        )))
    )
}

/// A dialog's kind, its title, and the name it suggests.
type What = (ChooserKind, &'static str, Option<&'static str>);

fn dialog(
    (kind, title, name): What,
    parent: Option<ParentWindow>,
) -> Result<FileChooserRequest, ValueError> {
    let mut request = FileChooserRequest::new(kind, title)?;
    if let Some(name) = name {
        request = request.with_suggested_name(name)?;
    }
    Ok(match parent {
        Some(parent) => request.with_parent(parent),
        None => request,
    })
}

/// The file that was chosen, or why there is none.
fn chosen(choice: Choice) -> Result<PathBuf, Problem> {
    match choice {
        Choice::Chosen(files) => {
            let first = files.paths().first();
            first
                .map(|path| path.as_path().to_owned())
                .ok_or_else(Problem::cancelled)
        }
        Choice::Dismissed | Choice::GivenUp => Err(Problem::cancelled()),
        Choice::NotWanted => Err(Problem::of(&OwnVaultError::Locked)),
        Choice::AlreadyOpen => Err(Problem::dialog_open()),
        Choice::Failed(error) => Err(Problem::no_dialog(&error.to_string())),
    }
}

impl Keeper {
    /// Lets the user choose a file in the system's dialog, for something with the open vault, and gives it to
    /// `then`. The dialog may stay open for long: it does not count as work with the vault, and when the
    /// vault was locked meanwhile the answer counts no more.
    pub(super) fn choose_file<F>(
        &self,
        action: Action,
        what: What,
        (dialogs, parent): (Option<FileDialogs>, Option<ParentWindow>),
        then: impl FnOnce(Self, PathBuf) -> F + Send + 'static,
    ) -> Request
    where
        F: Future<Output = Result<(), Problem>> + Send + 'static,
    {
        if !self.is_open() {
            let why = self.vault_or_why().err();
            return self.refuse(
                action,
                why.unwrap_or_else(|| Problem::of(&OwnVaultError::Locked)),
            );
        }
        let Some(dialogs) = dialogs else {
            return self.refuse(action, Problem::no_dialog("the window is not there yet"));
        };
        let asked = match dialog(what, parent) {
            Ok(asked) => asked,
            Err(error) => return self.refuse(action, Problem::no_dialog(&error.to_string())),
        };
        let request = self.number();
        let keeper = self.clone();
        self.0.runtime.spawn(async move {
            let still_wanted = {
                let keeper = keeper.clone();
                move || keeper.is_open()
            };
            let done = match chosen(dialogs.choose(asked, still_wanted).await) {
                Ok(path) => then(keeper.clone(), path).await,
                Err(why) => Err(why),
            };
            keeper.end(request, action, done.err());
        });
        request
    }

    /// The file to export to: [`VaultView::export_to`](crate::view::vault::VaultView::export_to).
    pub fn choose_export_file(
        &self,
        dialogs: Option<FileDialogs>,
        parent: Option<ParentWindow>,
    ) -> Request {
        let what = (ChooserKind::SaveFile, "Export credentials", Some(SUGGESTED));
        self.choose_file(
            Action::ChooseExport,
            what,
            (dialogs, parent),
            |keeper, path| async move {
                keeper.while_open(|shown| shown.view.export_to = Some(path));
                Ok(())
            },
        )
    }

    /// Writes the credentials with these `ids`, or all of them, to the file that was chosen. `password` is
    /// the vault's; `export_password` opens the file.
    pub fn export_credentials(
        &self,
        password: SecretString,
        export_password: SecretString,
        ids: Option<&[String]>,
    ) -> Request {
        let refuse = |why| self.refuse(Action::Export, why);
        let only = match ids {
            None => None,
            Some([]) => return refuse(Problem::nothing_chosen()),
            Some(ids) => match self.credentials_of(ids) {
                Some(ids) => Some(ids.into_iter().collect::<BTreeSet<_>>()),
                None => return refuse(Problem::no_such_credential()),
            },
        };
        let Some(to) = self.view().export_to else {
            return refuse(Problem::no_file());
        };
        self.ask(Action::Export, |keeper, vault| async move {
            let exported = vault
                .export(password, only, export_password, to.clone())
                .await?;
            keeper.change(|view| {
                view.export_to = None;
                view.notices.push(exported_notice(&exported, &to));
            });
            Ok(())
        })
    }

    /// The user gives the export up.
    pub fn forget_export(&self) {
        self.change(|view| view.export_to = None);
    }

    /// The file to import: [`VaultView::import_from`](crate::view::vault::VaultView::import_from).
    pub fn choose_import_file(
        &self,
        dialogs: Option<FileDialogs>,
        parent: Option<ParentWindow>,
    ) -> Request {
        let what = (ChooserKind::OpenFile, "Import credentials", None);
        self.choose_file(
            Action::ChooseImport,
            what,
            (dialogs, parent),
            |keeper, path| async move {
                keeper.forget_import();
                keeper.while_open(|shown| shown.view.import_from = Some(path));
                Ok(())
            },
        )
    }

    /// Reads the file that was chosen, which `export_password` opens:
    /// [`VaultView::import`](crate::view::vault::VaultView::import). Nothing is taken over yet.
    pub fn read_export(&self, export_password: SecretString) -> Request {
        let Some(from) = self.view().import_from else {
            return self.refuse(Action::ReadExport, Problem::no_file());
        };
        self.ask(Action::ReadExport, |keeper, vault| async move {
            // The vault forgets the one before, whatever becomes of this.
            keeper.alter(|shown| {
                shown.import = None;
                shown.view.import = None;
            });
            let read = vault.read_export(from, export_password).await?;
            keeper.while_open(|shown| {
                shown.import = Some(read.id);
                shown.view.import = Some(Importing::new(read.items));
            });
            Ok(())
        })
    }

    /// What becomes of the credential in `row` of the import: `leave`, `add` under `name` (a free one when
    /// that is empty), or `replace`. False when that cannot be.
    pub fn answer_import(&self, row: usize, word: &str, name: &str) -> bool {
        let mut taken = false;
        self.alter(|shown| {
            if let Some(import) = &mut shown.view.import {
                taken = import.answer(row, word, name);
            }
        });
        taken
    }

    /// Takes over what the answers say, all of it or nothing.
    pub fn import_credentials(&self) -> Request {
        let (id, import) = {
            let shown = super::lock(&self.0.shown);
            (shown.import, shown.view.import.clone())
        };
        let (Some(id), Some(import)) = (id, import) else {
            return self.refuse(Action::Import, Problem::no_file());
        };
        if import.taken() == 0 {
            return self.refuse(Action::Import, Problem::nothing_chosen());
        }
        self.ask_with(
            Action::Import,
            Problem::of_import,
            move |keeper, vault| async move {
                let replaces = import.replaces();
                let imported = vault.import(id, import.takes().to_vec()).await;
                let done = was_done(&imported);
                if done || is_gone(&imported) {
                    keeper.while_open(|shown| {
                        // Unless another was read meanwhile.
                        if shown.import == Some(id) {
                            shown.import = None;
                            shown.view.import = None;
                        }
                        if done {
                            shown.view.import_from = None;
                            shown.view.replaced = replaces;
                        }
                    });
                }
                let changed = imported?;
                keeper.tell_change(&changed, About::Contents);
                keeper.change(|view| view.notices.push(imported_notice(changed.value)));
                Ok(())
            },
        )
    }

    /// The user gives the import up.
    pub fn forget_import(&self) {
        if let Some(vault) = self.vault() {
            vault.forget_import();
        }
        self.alter(|shown| {
            shown.import = None;
            shown.view.import = None;
            shown.view.import_from = None;
        });
    }

    /// Gives the credentials that the last import replaced back what they had before. What it added stays.
    pub fn undo_import(&self) -> Request {
        self.ask_with(
            Action::UndoImport,
            Problem::of_undo,
            |keeper, vault| async move {
                let back: Result<Changed<usize>, _> = vault.undo_replace().await;
                if was_done(&back) || is_gone(&back) {
                    keeper.change(|view| view.replaced = 0);
                }
                let back = back?;
                keeper.tell_change(&back, About::Contents);
                keeper.change(|view| view.notices.push(put_back_notice(back.value)));
                Ok(())
            },
        )
    }

    /// The user has no use for that Undo any more: what was replaced is gone from memory too.
    pub fn forget_replaced(&self) {
        if let Some(vault) = self.vault() {
            vault.forget_replaced();
        }
        self.change(|view| view.replaced = 0);
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_platform::desktop::DesktopFailure;

    use super::*;

    #[test]
    fn a_dialog_that_was_closed_is_no_failure() {
        let why = |choice| {
            chosen(choice)
                .err()
                .map(|problem| (problem.kind, problem.text))
        };
        for closed in [Choice::Dismissed, Choice::GivenUp] {
            assert_eq!(why(closed), Some(("cancelled", String::new())));
        }
        let kind = |choice| why(choice).map(|(kind, _)| kind);
        assert_eq!(kind(Choice::NotWanted), Some("locked"));
        assert_eq!(kind(Choice::AlreadyOpen), Some("dialogOpen"));
        let failed = why(Choice::Failed(DesktopFailure::Missing.into()));
        let (kind, text) = failed.unwrap_or_default();
        assert_eq!(kind, "dialog");
        assert!(text.ends_with('.'), "{text}");
    }

    /// What they are made of never changes: they are right, or never.
    #[test]
    fn the_dialogs_can_be_asked_for() {
        for what in [
            (ChooserKind::SaveFile, "Export credentials", Some(SUGGESTED)),
            (ChooserKind::OpenFile, "Import credentials", None),
            (ChooserKind::OpenFile, "Choose a private key", None),
        ] {
            assert!(dialog(what, None).is_ok(), "{}", what.1);
        }
    }
}
