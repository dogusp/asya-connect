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

/// Where the window's messages go; nowhere when the watch could not begin.
#[derive(Debug, Default)]
pub(super) struct WindowFeed(Option<SessionLockFeed>);

impl WindowFeed {
    pub(super) fn message(&self, number: u32, parameter: usize) {
        if let Some(feed) = &self.0 {
            feed.message(number, parameter);
        }
    }

    pub(super) fn window_changed(
        &self,
        window: Option<&ParentWindow>,
    ) -> Result<(), SessionLockError> {
        match (&self.0, window) {
            (Some(feed), Some(window)) => feed.window_changed(window),
            _ => Err(SessionLockError),
        }
    }
}

/// On the window's thread.
pub(super) fn lock_watch(
    _context: PlatformContext,
    window: fn() -> Option<ParentWindow>,
) -> (
    WindowFeed,
    impl Future<Output = Result<SessionLockWatch, SessionLockError>> + Send,
) {
    let watch = window()
        .ok_or(SessionLockError)
        .and_then(|window| SessionLockWatch::at_window(&window));
    let (feed, watch) = match watch {
        Ok((feed, watch)) => (Some(feed), Ok(watch)),
        Err(error) => (None, Err(error)),
    };
    (WindowFeed(feed), std::future::ready(watch))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No watch could begin, so a new window does not make one: it goes on saying that nothing is heard.
    #[test]
    fn without_a_watch_a_new_window_changes_nothing() {
        let feed = WindowFeed::default();
        feed.message(0x02b1, 7);
        let window = ParentWindow::windows(0x1234).unwrap();
        assert!(feed.window_changed(Some(&window)).is_err());
        assert!(feed.window_changed(None).is_err());
    }
}
