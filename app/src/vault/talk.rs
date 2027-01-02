//! A conversation with a security key as the keeper follows it. The vault's own is the only one of the
//! program; the tests have one that says what they want.

use std::path::PathBuf;

use asya_connect_core::{
    KeptBackup, KeyConversation, KeyDone, KeyEvent, OwnVaultError, SecretString,
};

use crate::view::vault::{About, KeyView, change_notices, opening_notices};

/// Gives the PIN that was asked for; whether somebody still waited for it.
pub(super) type Answer = Box<dyn FnOnce(SecretString) -> bool + Send>;

/// What a conversation that went leaves behind.
#[derive(Debug, Default)]
pub(super) struct Came {
    /// What the user reads.
    pub(super) notices: Vec<String>,
    /// Older versions of the vault that still open with the password before; `None` when it is the same.
    pub(super) still_open: Option<Vec<PathBuf>>,
    /// A backup that was moved aside, of which the notices tell.
    pub(super) kept_backup: Option<KeptBackup>,
}

/// What comes next.
pub(super) enum Heard {
    /// What the user is to do now.
    Step(KeyView),
    /// The key's PIN is needed.
    Pin(KeyView, Answer),
    /// It is over.
    Done(Result<Came, OwnVaultError>),
}

/// Dropping it ends it.
pub(super) trait Conversation: Send + 'static {
    /// `None` after [`Heard::Done`]. Cancel safe.
    fn next(&mut self) -> impl Future<Output = Option<Heard>> + Send;

    /// The user gives it up.
    fn cancel(&self);
}

impl Conversation for KeyConversation {
    async fn next(&mut self) -> Option<Heard> {
        loop {
            return Some(match KeyConversation::next(self).await? {
                KeyEvent::Step(step) => Heard::Step(KeyView::step(&step)),
                KeyEvent::Pin(asked) => Heard::Pin(
                    KeyView::pin(asked.key.as_deref(), asked.tries_left, asked.trouble),
                    Box::new(move |pin| asked.answer(pin)),
                ),
                KeyEvent::Done(done) => Heard::Done(done.map(came)),
                // Kinds added later.
                _ => continue,
            });
        }
    }

    fn cancel(&self) {
        KeyConversation::cancel(self);
    }
}

fn came(done: KeyDone) -> Came {
    let notices = match &done {
        KeyDone::Opened(opened) => opening_notices(opened),
        KeyDone::Added(changed) => change_notices(changed, About::WayIn),
        KeyDone::PasswordReset(changed) => change_notices(changed, About::Password),
        // Kinds added later.
        _ => Vec::new(),
    };
    let kept_backup = match &done {
        KeyDone::Opened(opened) => opened.kept_backup.clone(),
        KeyDone::Added(changed) => changed.kept_backup.clone(),
        KeyDone::PasswordReset(changed) => changed.kept_backup.clone(),
        // Kinds added later.
        _ => None,
    };
    let still_open = match done {
        KeyDone::PasswordReset(changed) => {
            Some(changed.value.into_iter().map(|copy| copy.path).collect())
        }
        _ => None,
    };
    Came {
        notices,
        still_open,
        kept_backup,
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_core::{Changed, KeptReason, OldCopy, Saved, SecurityKeyId};

    use super::*;

    /// The old password may be the one that somebody else knows.
    #[test]
    fn a_new_password_in_place_of_a_forgotten_one_says_what_the_old_one_opens() {
        let path = PathBuf::from("vault.asyc.kept-1");
        let came = came(KeyDone::PasswordReset(Changed {
            value: vec![OldCopy {
                path: path.clone(),
                size: 1,
            }],
            saved: Saved::Unconfirmed,
            unfinished: None,
            kept_backup: None,
            keyring: None,
        }));
        assert_eq!(came.still_open, Some(vec![path]));
        assert_eq!(came.notices.len(), 1);
        assert_eq!(came.kept_backup, None);
    }

    #[test]
    fn a_backup_that_was_moved_aside_is_handed_on() {
        let backup = KeptBackup {
            path: PathBuf::from("vault.asyc.kept-1"),
            reason: KeptReason::Newer,
            is_new: true,
            exposed: None,
        };
        let came = came(KeyDone::Added(Changed {
            value: SecurityKeyId::from_bytes([1; 16]),
            saved: Saved::Confirmed,
            unfinished: None,
            kept_backup: Some(backup.clone()),
            keyring: None,
        }));
        assert_eq!(came.kept_backup, Some(backup));
        assert_eq!(came.notices.len(), 1);
        assert_eq!(came.still_open, None);
    }
}
