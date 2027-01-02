//! macOS: everything is asked of the system by this process, on its main thread, so the services and the
//! watch of the lock start once Qt's loop runs, after the window is shown.

use asya_connect_platform::PlatformContext;
use asya_connect_platform::desktop::{DesktopError, DesktopParts};
use asya_connect_platform::session_lock::{SessionLockError, SessionLockWatch};
use asya_connect_platform::values::ParentWindow;

pub(super) use super::toolkit::Look;
pub use super::user::Place;
pub(super) use super::user::context;

/// Links are events (`cpp/platform_macos.cpp`).
pub(super) const LINKS_COME_LATER: bool = true;

/// The lock that says who runs is a file in our own folder: without it two could run.
pub(super) const MAY_LACK_CONTEXT: bool = false;

impl Look {
    pub(super) fn parts(
        &self,
    ) -> impl Future<Output = Result<DesktopParts, DesktopError>> + Send + use<> {
        std::future::ready(Ok(DesktopParts))
    }
}

/// The system knows us by our bundle.
pub(super) fn identify() -> std::io::Result<()> {
    Ok(())
}

/// Nothing comes through the window here.
#[derive(Debug, Default)]
pub(super) struct WindowFeed;

impl WindowFeed {
    pub(super) fn message(&self, _number: u32, _parameter: usize) {}

    pub(super) fn window_changed(
        &self,
        _window: Option<&ParentWindow>,
    ) -> Result<(), SessionLockError> {
        Ok(())
    }
}

pub(super) fn lock_watch(
    _context: Option<PlatformContext>,
    _window: fn() -> Option<ParentWindow>,
) -> (WindowFeed, impl Future<Output = SessionLockWatch> + Send) {
    (WindowFeed, SessionLockWatch::start())
}
