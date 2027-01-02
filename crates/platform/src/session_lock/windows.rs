//! Windows: messages to the main window. The window belongs to the toolkit, so the application hands
//! every native message to [`SessionLockFeed::message`] (Qt's native event filter).

use std::num::NonZeroU32;

use windows_sys::Win32::UI::WindowsAndMessaging::{
    WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK, WTS_SESSION_UNLOCK,
};

use super::{News, SessionLockError, SessionLockWatch};
use crate::raw;
use crate::values::ParentWindow;

/// Asks Windows for the messages as long as it lives.
#[derive(Debug)]
pub(super) struct Source(NonZeroU32);

impl Drop for Source {
    fn drop(&mut self) {
        // The window may be gone already, and its messages with it.
        let _ = raw::session_messages(self.0, false);
    }
}

/// Where the application puts the window's messages.
#[derive(Debug)]
pub struct SessionLockFeed(News);

impl SessionLockFeed {
    /// Looks at one native message: its number and its `wParam`. All but one kind are ignored.
    pub fn message(&self, number: u32, parameter: usize) {
        if let Some(locked) = locked(number, parameter) {
            self.0.tell(locked);
        }
    }
}

fn locked(number: u32, parameter: usize) -> Option<bool> {
    if number != WM_WTSSESSION_CHANGE {
        return None;
    }
    match u32::try_from(parameter).ok()? {
        WTS_SESSION_LOCK => Some(true),
        WTS_SESSION_UNLOCK => Some(false),
        _ => None,
    }
}

impl SessionLockWatch {
    /// Follows the lock through messages to `window`, a window of this process that lives as long as
    /// the watch.
    ///
    /// # Errors
    ///
    /// [`SessionLockError`] when Windows refuses, or `window` is not one of Windows.
    pub fn at_window(window: &ParentWindow) -> Result<(SessionLockFeed, Self), SessionLockError> {
        let window = window.windows_handle().ok_or(SessionLockError)?;
        raw::session_messages(window, true).map_err(|_| SessionLockError)?;
        let (news, state) = News::new();
        Ok((SessionLockFeed(news), Self::new(state, Source(window))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_lock_of_the_session_counts() {
        assert_eq!(locked(0x02b1, 7), Some(true));
        assert_eq!(locked(0x02b1, 8), Some(false));
        // Signed in, and another message.
        assert_eq!(locked(0x02b1, 5), None);
        assert_eq!(locked(0x0010, 7), None);
    }
}
