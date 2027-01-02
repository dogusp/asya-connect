//! macOS: switching to another user is documented (`NSWorkspaceSessionDidResignActiveNotification`);
//! the lock of the screen is not. Many programs listen for `com.apple.screenIsLocked`, but any program
//! may send it, and a later macOS may stop. So how well it is heard is [`LockHeard::IfReported`] until the
//! system has told of a lock once. Whether the session is locked already is asked after that
//! (`CGSessionCopyCurrentDictionary`, whose entry for the lock is not documented either).
//!
//! Going to sleep is documented (`NSWorkspaceWillSleepNotification`); macOS waits for its observers.

use std::ptr::NonNull;
use std::sync::Arc;
use std::time::Duration;

use block2::RcBlock;
use dispatch2::DispatchQueue;
use objc2::MainThreadMarker;
use objc2_app_kit::{NSWorkspace, NSWorkspaceWillSleepNotification};
use objc2_foundation::NSNotification;
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::{BEFORE_SLEEP, LockHeard, News, SessionLockWatch};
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
            hear_sleep({
                let news = Arc::clone(&news);
                move || news.lock_before_sleep(BEFORE_SLEEP)
            });
            news.sleep_heard(LockHeard::Heard);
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

/// Calls `sleeps` each time the computer goes to sleep, until the program ends. macOS posts this on the
/// thread of the main loop and sleeps once the observers returned.
///
/// **Rests on M6**: that it comes before a laptop sleeps whose lid is closed, and that the lock is done by
/// then.
fn hear_sleep(sleeps: impl Fn() + Send + Sync + 'static) {
    let told = RcBlock::new(move |_: NonNull<NSNotification>| sleeps());
    // SAFETY: a name that the system defines for the life of the program, no object and no queue, and a
    // block that may run on any thread. What is returned is never let go of, so the observer stays.
    std::mem::forget(unsafe {
        NSWorkspace::sharedWorkspace()
            .notificationCenter()
            .addObserverForName_object_queue_usingBlock(
                Some(NSWorkspaceWillSleepNotification),
                None,
                None,
                &told,
            )
    });
}
