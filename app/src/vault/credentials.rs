//! The credentials in the vault, as the editor changes them. Secrets go in and never come out here: what
//! connects asks the vault itself.

use asya_connect_core::{EntryId, OwnVault, OwnVaultError, Secret, SecretBytes, SecretString};
use asya_connect_fs::{FsError, read_file};
use asya_connect_platform::values::{ChooserKind, ParentWindow};

use super::exports::was_done;
use super::{Keeper, Request};
use crate::desktop::FileDialogs;
use crate::view::vault::credentials::Facts;
use crate::view::vault::{About, Action, Problem};

/// Larger than any private key. Who chooses another file hears that it is none.
const MAX_KEY_FILE: u64 = 64 * 1024;

/// What a pasted key is called where a chosen one has its file's name.
const PASTED: &str = "Pasted";

/// A text field's way to say that there is nothing.
fn some(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// Whether there is a private key in `text`, by its first line, in one of the forms that Asya Connect reads.
/// What is in it is looked at when it is used.
fn is_private_key(text: &[u8]) -> bool {
    text.trim_ascii_start().starts_with(b"PuTTY-User-Key-File-")
        || text
            .split(|byte| *byte == b'\n')
            .map(<[u8]>::trim_ascii)
            .any(|line| line.starts_with(b"-----BEGIN ") && line.ends_with(b"PRIVATE KEY-----"))
}

/// What the user typed for one credential.
fn secret_of(
    kind: &str,
    user: &str,
    secret: &SecretString,
    key_file: &str,
    key: Option<&SecretBytes>,
) -> Result<Secret, Problem> {
    let user = some(user);
    let secret = SecretBytes::from_secret_string(secret);
    Ok(match kind {
        "password" => Secret::Password {
            user,
            password: secret,
        },
        "sshKey" => Secret::SshKey {
            user,
            private_key: SecretBytes::copy_from(key.ok_or_else(Problem::no_key)?.expose_secret()),
            passphrase: (!secret.is_empty()).then_some(secret),
            // Those of a key before this one are not this one's.
            public_key: None,
            certificate: None,
        },
        "keyPassphrase" => Secret::KeyPassphrase {
            user,
            key_file: some(key_file),
            passphrase: secret,
        },
        "token" => Secret::Token {
            user,
            token: secret,
        },
        _ => return Err(Problem::no_such_kind()),
    })
}

impl Keeper {
    /// One more credential called `name`, of a `kind` by QML's word. `secret` is the password, the token, or
    /// the passphrase, which is empty for a key that has none; the key itself was chosen or pasted before
    /// ([`VaultView::new_key`](crate::view::vault::VaultView::new_key)). What `kind` has no use for is left out.
    pub fn add_credential(
        &self,
        kind: &str,
        name: String,
        user: &str,
        notes: String,
        secret: &SecretString,
        key_file: &str,
    ) -> Request {
        let secret = match self.secret(kind, user, secret, key_file) {
            Ok(secret) => secret,
            Err(why) => return self.refuse(Action::AddCredential, why),
        };
        // A space at the end is nobody's wish, and no connection would find the name without it.
        let name = name.trim().to_owned();
        self.ask(Action::AddCredential, |keeper, vault| async move {
            let added = vault.add(name, secret, notes).await;
            if was_done(&added) {
                keeper.forget_key();
            }
            keeper.tell_change(&added?, About::Contents);
            Ok(())
        })
    }

    /// Another secret, and user name, for the credential `name`, which keeps its notes.
    pub fn replace_credential(
        &self,
        name: String,
        kind: &str,
        user: &str,
        secret: &SecretString,
        key_file: &str,
    ) -> Request {
        let secret = match self.secret(kind, user, secret, key_file) {
            Ok(secret) => secret,
            Err(why) => return self.refuse(Action::ReplaceSecret, why),
        };
        self.ask(Action::ReplaceSecret, |keeper, vault| async move {
            let replaced = vault.replace_secret(name.clone(), secret).await;
            if was_done(&replaced) {
                keeper.forget_key();
                keeper.show_again(&vault, &name, &name).await;
            }
            keeper.tell_change(&replaced?, About::Contents);
            Ok(())
        })
    }

    fn secret(
        &self,
        kind: &str,
        user: &str,
        secret: &SecretString,
        key_file: &str,
    ) -> Result<Secret, Problem> {
        let shown = super::lock(&self.0.shown);
        secret_of(kind, user, secret, key_file, shown.key.as_ref())
    }

    /// Another user name for the credential `name`, or none, which an empty `user` stands for. Its secret is
    /// not asked for and stays.
    pub fn set_user(&self, name: String, user: &str) -> Request {
        let user = some(user);
        self.ask(Action::SetUser, |keeper, vault| async move {
            let changed = vault.set_user(name.clone(), user).await;
            if was_done(&changed) {
                keeper.show_again(&vault, &name, &name).await;
            }
            keeper.tell_change(&changed?, About::Contents);
            Ok(())
        })
    }

    /// Other notes for the credential `name`.
    pub fn set_notes(&self, name: String, notes: String) -> Request {
        self.ask(Action::SetNotes, |keeper, vault| async move {
            let changed = vault.set_notes(name.clone(), notes).await;
            if was_done(&changed) {
                keeper.show_again(&vault, &name, &name).await;
            }
            keeper.tell_change(&changed?, About::Contents);
            Ok(())
        })
    }

    /// Another name for the credential `name`.
    pub fn rename_credential(&self, name: String, new: String) -> Request {
        let new = new.trim().to_owned();
        self.ask(Action::RenameCredential, |keeper, vault| async move {
            let changed = vault.rename(name.clone(), new.clone()).await;
            if was_done(&changed) {
                keeper.show_again(&vault, &name, &new).await;
            }
            keeper.tell_change(&changed?, About::Contents);
            Ok(())
        })
    }

    /// Removes the credential `name`, which [`undo_remove`](Self::undo_remove) puts back as long as
    /// [`VaultView::removed`](crate::view::vault::VaultView::removed) has its name.
    pub fn remove_credential(&self, name: String) -> Request {
        self.ask(Action::RemoveCredential, |keeper, vault| async move {
            let removed = vault.remove(name.clone()).await;
            if was_done(&removed) {
                keeper.while_open(|shown| {
                    let view = &mut shown.view;
                    if view.facts.as_ref().is_some_and(|facts| facts.name == name) {
                        view.facts = None;
                    }
                    view.removed = Some(name);
                });
            }
            keeper.tell_change(&removed?, About::Contents);
            Ok(())
        })
    }

    /// Puts the credential back that was removed last.
    pub fn undo_remove(&self) -> Request {
        self.ask_with(
            Action::UndoRemove,
            Problem::of_undo,
            |keeper, vault| async move {
                let back = vault.undo_remove().await;
                if was_done(&back) || super::exports::is_gone(&back) {
                    keeper.change(|view| view.removed = None);
                }
                keeper.tell_change(&back?, About::Contents);
                Ok(())
            },
        )
    }

    /// The user has no use for that Undo any more: the credential is gone from memory too.
    pub fn forget_removed(&self) {
        if let Some(vault) = self.vault() {
            vault.forget_removed();
        }
        self.change(|view| view.removed = None);
    }

    /// Shows what the editor needs of the credential `name` beside the list, never its secret:
    /// [`VaultView::facts`](crate::view::vault::VaultView::facts).
    pub fn show_credential(&self, name: String) -> Request {
        self.ask(Action::ShowCredential, |keeper, vault| async move {
            let facts = vault.with_credential(&name, Facts::of).await?;
            keeper.while_open(|shown| shown.view.facts = Some(facts));
            Ok(())
        })
    }

    /// The editor is closed: what it showed and a key that was not saved are forgotten.
    pub fn close_editor(&self) {
        self.change(|view| view.facts = None);
        self.forget_key();
    }

    /// If the editor shows the credential that was called `name`, it shows it as it is now.
    async fn show_again(&self, vault: &OwnVault, name: &str, now: &str) {
        let shown = |keeper: &Self| {
            let facts = keeper.view().facts;
            facts.is_some_and(|facts| facts.name == name)
        };
        if !shown(self) {
            return;
        }
        let facts = vault.with_credential(now, Facts::of).await.ok();
        // The user may have gone on to another one meanwhile.
        if shown(self) {
            self.while_open(|shown| shown.view.facts = facts);
        }
    }

    /// The private key for the credential that is added or changed next, from a file that the user chooses
    /// in the system's dialog.
    pub fn choose_key_file(
        &self,
        dialogs: Option<FileDialogs>,
        parent: Option<ParentWindow>,
    ) -> Request {
        let what = (ChooserKind::OpenFile, "Choose a private key", None);
        self.choose_file(
            Action::TakeKey,
            what,
            (dialogs, parent),
            |keeper, path| async move {
                let named = path
                    .file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
                let read = keeper
                    .0
                    .runtime
                    .spawn_blocking(move || read_file(&path, MAX_KEY_FILE));
                let bytes = match read.await {
                    Ok(Ok(Some(bytes))) => SecretBytes::from(bytes),
                    Ok(Err(FsError::TooLarge { .. })) => return Err(Problem::not_a_private_key()),
                    Ok(Ok(None)) => {
                        return Err(Problem::file_unreadable(&FsError::NotFound.to_string()));
                    }
                    Ok(Err(error)) => return Err(Problem::file_unreadable(&error.to_string())),
                    Err(_) => return Err(Problem::of(&OwnVaultError::Interrupted)),
                };
                keeper.take_key(bytes, named)
            },
        )
    }

    /// The same, from text that the user pasted.
    pub fn paste_key(&self, text: &SecretString) -> Request {
        let taken = self.take_key(SecretBytes::from_secret_string(text), PASTED.to_owned());
        let request = self.number();
        self.end(request, Action::TakeKey, taken.err());
        request
    }

    fn take_key(&self, key: SecretBytes, named: String) -> Result<(), Problem> {
        if !self.is_open() {
            return Err(Problem::of(&OwnVaultError::Locked));
        }
        if !is_private_key(key.expose_secret()) {
            return Err(Problem::not_a_private_key());
        }
        self.while_open(|shown| {
            shown.key = Some(key);
            shown.view.new_key = Some(named);
        });
        Ok(())
    }

    fn forget_key(&self) {
        self.alter(|shown| {
            shown.key = None;
            shown.view.new_key = None;
        });
    }

    /// The credentials whose ids are `ids`, as the list has them in text; `None` when one is not there.
    pub(super) fn credentials_of(&self, ids: &[String]) -> Option<Vec<EntryId>> {
        let credentials = self.view().credentials;
        ids.iter()
            .map(|id| {
                let found = credentials.iter().find(|info| info.id.to_string() == *id);
                found.map(|info| info.id)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nmade up\n-----END OPENSSH PRIVATE KEY-----\n";

    #[test]
    fn a_private_key_is_told_from_what_people_choose_by_mistake() {
        for key in [
            KEY,
            "Bag Attributes\r\n-----BEGIN ENCRYPTED PRIVATE KEY-----\r\nmade up\r\n",
            "-----BEGIN RSA PRIVATE KEY-----\nmade up",
            "PuTTY-User-Key-File-3: ssh-ed25519\n",
        ] {
            assert!(is_private_key(key.as_bytes()), "{key}");
        }
        for other in [
            "",
            "ssh-ed25519 AAAAmadeup operator@example.com\n",
            "-----BEGIN CERTIFICATE-----\nmade up\n",
            "---- BEGIN SSH2 PUBLIC KEY ----\n",
            "-----BEGIN PUBLIC KEY-----\n",
            "the words PRIVATE KEY----- in a letter\n",
        ] {
            assert!(!is_private_key(other.as_bytes()), "{other}");
        }
    }

    #[test]
    fn what_was_typed_becomes_the_secret_of_its_kind() {
        let key = SecretBytes::copy_from(KEY.as_bytes());
        let typed = |kind: &str, secret: &str, key: Option<&SecretBytes>| {
            secret_of(
                kind,
                " operator ",
                &SecretString::from(secret),
                " ~/key ",
                key,
            )
        };
        let Ok(Secret::Password { user, password }) = typed("password", "made up", None) else {
            panic!("no password");
        };
        assert_eq!(user.as_deref(), Some("operator"));
        assert_eq!(password.expose_secret(), b"made up");

        // A key without a passphrase has none, not an empty one.
        let Ok(Secret::SshKey {
            private_key,
            passphrase,
            ..
        }) = typed("sshKey", "", Some(&key))
        else {
            panic!("no key");
        };
        assert_eq!(private_key.expose_secret(), KEY.as_bytes());
        assert!(passphrase.is_none());
        let Ok(Secret::SshKey { passphrase, .. }) = typed("sshKey", "made up", Some(&key)) else {
            panic!("no key");
        };
        assert!(passphrase.is_some());

        let Ok(Secret::KeyPassphrase { key_file, .. }) = typed("keyPassphrase", "made up", None)
        else {
            panic!("no passphrase");
        };
        assert_eq!(key_file.as_deref(), Some("~/key"));
        assert!(matches!(
            typed("token", "made up", None),
            Ok(Secret::Token { .. })
        ));

        let why = |made: Result<Secret, Problem>| made.err().map(|problem| problem.kind);
        assert_eq!(why(typed("sshKey", "", None)), Some("noKey"));
        assert_eq!(why(typed("made up", "", None)), Some("failed"));
    }
}
