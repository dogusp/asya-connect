//! Windows: file dialogs and links go to `asya-connect-dialogs.exe`, beside this program; the lock of
//! the screen comes as messages to our window.

use asya_connect_platform::PlatformContext;
use asya_connect_platform::desktop::{DesktopError, DesktopFailure, DesktopParts};
use asya_connect_platform::session_lock::{SessionLockError, SessionLockFeed, SessionLockWatch};
use asya_connect_platform::values::ParentWindow;
use asya_connect_sandbox::UnconfinedProgram;

use super::Cause;
pub(super) use super::toolkit::Look;
pub use super::user::Place;
pub(super) use super::user::context;

/// Links are on the command line.
pub(super) const LINKS_COME_LATER: bool = false;

/// What is asked first is who the user is, and a Windows that cannot say that is broken.
pub(super) const MAY_LACK_CONTEXT: bool = false;

/// Blocks for a few questions to the file system.
fn dialogs_program() -> Result<UnconfinedProgram, Cause> {
    Ok(UnconfinedProgram::open(
        asya_connect_core::locate_dialogs()?
    )?)
}

impl Look {
    pub(super) fn parts(
        &self,
    ) -> impl Future<Output = Result<DesktopParts, DesktopError>> + Send + use<> {
        async {
            let opened = tokio::task::spawn_blocking(dialogs_program)
                .await
                .map_err(Cause::from)
                .and_then(|opened| opened);
            opened
                .map(DesktopParts::dialogs)
                .map_err(|error| DesktopError {
                    failure: DesktopFailure::NotStarted,
                    detail: Some(error.to_string()),
                })
        }
    }
}

/// The same as in the shortcut that the installer makes, which notifications need.
pub(super) fn identify() -> std::io::Result<()> {
    crate::raw::set_application_id(crate::APP_ID)
}

/// Where the window's messages go.
#[derive(Debug)]
pub(super) struct WindowFeed(SessionLockFeed);

impl WindowFeed {
    pub(super) fn message(&self, number: u32, parameter: usize) {
        self.0.message(number, parameter);
    }

    pub(super) fn window_changed(
        &self,
        window: Option<&ParentWindow>,
    ) -> Result<(), SessionLockError> {
        self.0.window_changed(window)
    }
}

/// On the window's thread, inside the runtime.
pub(super) fn lock_watch(
    _context: Option<PlatformContext>,
    window: fn() -> Option<ParentWindow>,
) -> (WindowFeed, impl Future<Output = SessionLockWatch> + Send) {
    let (feed, watch) = SessionLockWatch::at_window(window().as_ref());
    (WindowFeed(feed), std::future::ready(watch))
}

#[cfg(test)]
mod tests {
    use asya_connect_platform::session_lock::{LockHeard, SessionLockEvent};

    use super::*;
    use crate::bridge::native;

    /// There was no window to ask for yet: the messages count all the same, and nobody says that it is
    /// heard.
    #[tokio::test]
    async fn without_a_window_it_is_not_heard() {
        let (feed, watch) = lock_watch(None, || None);
        let mut watch = watch.await;
        assert_eq!(watch.heard(), LockHeard::NotHeard);
        assert!(feed.window_changed(None).is_err());
        assert_eq!(*watch.sleep_heard().borrow(), LockHeard::NotHeard);
        feed.message(0x02b1, 7);
        assert_eq!(watch.next().await, Some(SessionLockEvent::Locked));
    }

    /// As Qt calls it. The one test that uses the place for the window's feed: it is the process's own.
    #[tokio::test]
    async fn the_windows_messages_reach_the_watch_through_qts_hooks() {
        let (feed, watch) = lock_watch(None, || None);
        let mut watch = watch.await;
        native::follow_window(super::super::WindowFeed(feed));
        // No window has this number, so Windows refuses; what comes all the same counts.
        native::native_window_made(0x7fff_fff0);
        native::window_message(0x0010, 7);
        native::window_message(0x02b1, 7);
        assert_eq!(watch.next().await, Some(SessionLockEvent::Locked));
        assert_eq!(watch.heard(), LockHeard::NotHeard);
    }
}
