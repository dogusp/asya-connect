//! macOS: switching to another user is documented (`NSWorkspaceSessionDidResignActiveNotification`);
//! the lock of the screen is not. Many programs listen for `com.apple.screenIsLocked`, but any program
//! may send it, and a later macOS may stop. So how well it is heard is [`LockHeard::IfReported`] until the
//! system has told of a lock once. Whether the session is locked already is asked after that
//! (`CGSessionCopyCurrentDictionary`, whose entry for the lock is not documented either).

use std::sync::Arc;
use std::time::Duration;

use dispatch2::DispatchQueue;
use objc2::MainThreadMarker;
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::{LockHeard, News, SessionLockWatch};
use crate::raw;

/// How long the main loop may take to get to it. One that has ended never does.
const LIMIT: Duration = Duration::from_secs(30);

/// The observers stay until the program ends; there is one watch.
#[derive(Debug)]
pub(super) struct Source;

impl SessionLockWatch {
    /// Follows the lock. The program's main loop must run; called once. If it does not run within
    /// [`LIMIT`], nothing is heard ([`SessionLockWatch::heard`]).
    pub async fn start() -> Self {
        let (news, state) = News::new();
        // If nobody listens, the news ends here, and the watch with it.
        let _ = timeout(LIMIT, m6_hear_session(news)).await;
        Self::new(state, Source)
    }
}

/// **Rests on M6**: that `com.apple.screenIsLocked` comes to a program with an ad-hoc signature, at once
/// and also while another program is in front (the lock screen always is), and what the system answers
/// while the screen is locked. If it does not come, only switching users locks the vault.
fn m6_hear_session(news: News) -> oneshot::Receiver<()> {
    let (sender, listening) = oneshot::channel();
    DispatchQueue::main().exec_async(move || {
        // Nobody waits any more: it was said that nothing is heard.
        if sender.is_closed() {
            return;
        }
        if let Some(main) = MainThreadMarker::new() {
            let news = Arc::new(news);
            raw::hear_session(
                {
                    // Says nothing of whether the lock of the screen is told.
                    let news = Arc::clone(&news);
                    move |away| news.tell(away)
                },
                {
                    let news = Arc::clone(&news);
                    move |locked| {
                        news.tell(locked);
                        news.heard(LockHeard::Heard);
                    }
                },
                main,
            );
            // After that, so that no lock falls between the two.
            news.heard(match raw::session_is_locked() {
                Some(locked) => {
                    news.tell(locked);
                    LockHeard::IfReported
                }
                None => LockHeard::NotHeard,
            });
            let _ = sender.send(());
        }
    });
    listening
}
