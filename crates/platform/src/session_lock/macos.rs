//! macOS: switching to another user is documented (`NSWorkspaceSessionDidResignActiveNotification`);
//! the lock of the screen is not. Many programs listen for `com.apple.screenIsLocked`, but any program
//! may send it, and a later macOS may stop.

use dispatch2::DispatchQueue;
use objc2::MainThreadMarker;
use tokio::sync::oneshot;

use super::{News, SessionLockError, SessionLockWatch};
use crate::{PlatformContext, raw};

/// The observers stay until the program ends; there is one watch.
#[derive(Debug)]
pub(super) struct Source;

impl SessionLockWatch {
    /// Follows the lock. The program's main loop must run; called once.
    ///
    /// # Errors
    ///
    /// [`SessionLockError`] when the main loop ended.
    pub async fn start(_context: &PlatformContext) -> Result<Self, SessionLockError> {
        let (news, state) = News::new();
        m6_hear_session(news).await.map_err(|_| SessionLockError)?;
        Ok(Self::new(state, Source))
    }
}

/// **Rests on M6**: that `com.apple.screenIsLocked` comes to a program with an ad-hoc signature. If it
/// does not, only switching users locks the vault.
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
