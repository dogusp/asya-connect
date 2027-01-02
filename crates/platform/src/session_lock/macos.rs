//! macOS: switching to another user is documented (`NSWorkspaceSessionDidResignActiveNotification`);
//! the lock of the screen is not. Many programs listen for `com.apple.screenIsLocked`, but any program
//! may send it, and a later macOS may stop.

use std::time::Duration;

use dispatch2::DispatchQueue;
use objc2::MainThreadMarker;
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::{News, SessionLockError, SessionLockWatch};
use crate::{PlatformContext, raw};

/// How long the main loop may take to get to it. One that has ended never does.
const LIMIT: Duration = Duration::from_secs(30);

/// The observers stay until the program ends; there is one watch.
#[derive(Debug)]
pub(super) struct Source;

impl SessionLockWatch {
    /// Follows the lock. The program's main loop must run; called once.
    ///
    /// # Errors
    ///
    /// [`SessionLockError`] when the main loop does not run, or not within [`LIMIT`].
    pub async fn start(_context: &PlatformContext) -> Result<Self, SessionLockError> {
        let (news, state) = News::new();
        match timeout(LIMIT, m6_hear_session(news)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return Err(SessionLockError),
        }
        Ok(Self::new(state, Source))
    }
}

/// **Rests on M6**: that `com.apple.screenIsLocked` comes to a program with an ad-hoc signature, at once
/// and also while another program is in front (the lock screen always is). If it does not, only switching
/// users locks the vault.
fn m6_hear_session(news: News) -> oneshot::Receiver<()> {
    let (sender, listening) = oneshot::channel();
    DispatchQueue::main().exec_async(move || {
        if let Some(main) = MainThreadMarker::new() {
            let news = std::sync::Arc::new(news);
            raw::hear_session(move |locked| news.tell(locked), main);
            let _ = sender.send(());
        }
    });
    listening
}
