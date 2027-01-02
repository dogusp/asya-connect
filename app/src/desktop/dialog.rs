//! The desktop's file dialogs, one at a time.
//!
//! The dialog is another program's: it may hang, be lost behind another window, or answer after the
//! user went on. So the window can say that it waits ([`FileDialogs::open`]), the user can give the
//! dialog up ([`FileDialogs::give_up`]), and an answer counts only if who asked still wants it then: an
//! item may be gone by that time, or the vault locked.

use std::sync::{Arc, Mutex, PoisonError};

use asya_connect_platform::desktop::DesktopError;
use asya_connect_platform::values::{ChosenFiles, FileChooserRequest};
use tokio::sync::{Notify, watch};

use super::Services;

/// How a dialog ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice<T = ChosenFiles> {
    /// The user chose.
    Chosen(T),
    /// The user closed the dialog.
    Dismissed,
    /// The user gave it up in our window.
    GivenUp,
    /// The user chose, but what it was for is no longer there.
    NotWanted,
    /// Another dialog is still open: the window says so already.
    AlreadyOpen,
    /// The desktop has no dialog, or it failed. To be said to the user.
    Failed(DesktopError),
}

/// See the module. Cheap to clone; all clones know of the same dialog.
#[derive(Clone, Debug)]
pub struct FileDialogs {
    services: Services,
    /// Tells the dialog that is open that it is given up.
    current: Arc<Mutex<Option<Arc<Notify>>>>,
    open: Arc<watch::Sender<bool>>,
}

/// No dialog is open any more, however it ended.
struct Closes<'a>(&'a FileDialogs);

impl Drop for Closes<'_> {
    fn drop(&mut self) {
        *self.0.lock() = None;
        self.0.open.send_replace(false);
    }
}

impl FileDialogs {
    /// With the dialogs of `services`.
    #[must_use]
    pub fn new(services: Services) -> Self {
        Self {
            services,
            current: Arc::default(),
            open: Arc::new(watch::Sender::new(false)),
        }
    }

    /// Shows a dialog. `still_wanted` is asked when the user has chosen: whether what the choice is for
    /// is still there. Dropping the future closes the dialog.
    pub async fn choose(
        &self,
        request: FileChooserRequest,
        still_wanted: impl FnOnce() -> bool,
    ) -> Choice {
        self.ask(self.services.choose_files(request), still_wanted)
            .await
    }

    async fn ask<T>(
        &self,
        answer: impl Future<Output = Result<Option<T>, DesktopError>>,
        still_wanted: impl FnOnce() -> bool,
    ) -> Choice<T> {
        let given_up = Arc::new(Notify::new());
        {
            let mut current = self.lock();
            if current.is_some() {
                return Choice::AlreadyOpen;
            }
            *current = Some(Arc::clone(&given_up));
        }
        let _closes = Closes(self);
        self.open.send_replace(true);
        let answer = tokio::select! {
            // Given up is given up, also when the answer comes in the same moment.
            biased;
            () = given_up.notified() => return Choice::GivenUp,
            answer = answer => answer,
        };
        match answer {
            Ok(Some(chosen)) => {
                if still_wanted() {
                    Choice::Chosen(chosen)
                } else {
                    Choice::NotWanted
                }
            }
            Ok(None) => Choice::Dismissed,
            Err(error) => Choice::Failed(error),
        }
    }

    /// Gives the open dialog up, if there is one.
    pub fn give_up(&self) {
        if let Some(current) = &*self.lock() {
            current.notify_one();
        }
    }

    /// Whether a dialog is open, now and whenever that changes.
    #[must_use]
    pub fn open(&self) -> watch::Receiver<bool> {
        self.open.subscribe()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Arc<Notify>>> {
        self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};

    use asya_connect_platform::desktop::DesktopFailure;

    use super::*;

    fn dialogs() -> FileDialogs {
        FileDialogs::new(Services::default())
    }

    #[tokio::test]
    async fn an_answer_counts_only_if_it_is_still_wanted() {
        let dialogs = dialogs();
        let chosen = || ready(Ok(Some("file")));
        assert_eq!(dialogs.ask(chosen(), || true).await, Choice::Chosen("file"));
        assert_eq!(dialogs.ask(chosen(), || false).await, Choice::NotWanted);
        let closed: Result<Option<&str>, DesktopError> = Ok(None);
        assert_eq!(dialogs.ask(ready(closed), || true).await, Choice::Dismissed);
        let failed: Result<Option<&str>, DesktopError> = Err(DesktopFailure::Missing.into());
        assert_eq!(
            dialogs.ask(ready(failed), || true).await,
            Choice::Failed(DesktopFailure::Missing.into())
        );
        assert!(!*dialogs.open().borrow());
    }

    #[tokio::test]
    async fn a_dialog_that_hangs_is_given_up_and_the_next_one_opens() {
        let dialogs = dialogs();
        // Nothing is open yet: this is forgotten and not kept for the next one.
        dialogs.give_up();
        let mut open = dialogs.open();
        let hanging = tokio::spawn({
            let dialogs = dialogs.clone();
            async move {
                dialogs
                    .ask::<()>(pending(), || panic!("nothing was chosen"))
                    .await
            }
        });
        open.wait_for(|open| *open).await.unwrap();
        assert_eq!(
            dialogs.ask(ready(Ok(Some(()))), || true).await,
            Choice::AlreadyOpen
        );
        assert!(*open.borrow(), "the one that was refused closes nothing");
        dialogs.give_up();
        assert_eq!(hanging.await.unwrap(), Choice::GivenUp);
        assert!(!*dialogs.open().borrow());
        assert_eq!(
            dialogs.ask(ready(Ok(Some(()))), || true).await,
            Choice::Chosen(())
        );
    }

    /// Who asked went away: the dialog goes with it, and the window does not say that it waits.
    #[tokio::test]
    async fn a_dropped_question_is_over() {
        let dialogs = dialogs();
        let mut open = dialogs.open();
        let hanging = tokio::spawn({
            let dialogs = dialogs.clone();
            async move { dialogs.ask::<()>(pending(), || true).await }
        });
        open.wait_for(|open| *open).await.unwrap();
        hanging.abort();
        open.wait_for(|open| !*open).await.unwrap();
    }
}
