//! Windows: messages to the main window. The window belongs to the toolkit, so the application hands
//! every native message to [`SessionLockFeed::message`] (Qt's native event filter).
//!
//! Windows sends them to a window and not to a program. Qt destroys the window and makes another one when
//! some of its properties change, and then nothing would come any more: the application calls
//! [`SessionLockFeed::window_changed`] whenever the window has another number. What happened in between is
//! asked for then. Only a session that was locked and unlocked again in between goes unnoticed.

use std::io;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};

use windows_sys::Win32::System::RemoteDesktop::{
    WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK, WTSActive,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
    WTS_SESSION_LOGOFF, WTS_SESSION_UNLOCK,
};

use super::{News, SessionLockError, SessionLockWatch};
use crate::raw;
use crate::values::ParentWindow;

/// The window that gets the messages; `None` once the watch is over.
type Window = Arc<Mutex<Option<NonZeroU32>>>;

/// Asks Windows for the messages as long as it lives.
#[derive(Debug)]
pub(super) struct Source(Window);

impl Drop for Source {
    fn drop(&mut self) {
        let window = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(window) = window {
            // The window may be gone already, and its messages with it.
            let _ = raw::session_messages(window, false);
        }
    }
}

/// Where the application puts the window's messages.
#[derive(Debug)]
pub struct SessionLockFeed {
    news: News,
    window: Window,
    /// Whether the session is locked now.
    ask: fn() -> io::Result<bool>,
}

impl SessionLockFeed {
    /// Looks at one native message: its number and its `wParam`. All but one kind are ignored.
    pub fn message(&self, number: u32, parameter: usize) {
        if let Some(locked) = locked(number, parameter) {
            self.news.tell(locked);
        }
    }

    /// Goes on with another window, which the toolkit made in the place of the first. To be called also
    /// when the new one has the number of the old: the old one's messages ended with it. After the watch
    /// was dropped this does nothing.
    ///
    /// # Errors
    ///
    /// [`SessionLockError`] when Windows refuses, or `window` is not one of Windows: nothing is heard
    /// then until it is called with a window that Windows takes. Also when Windows does not say whether
    /// the session was locked meanwhile: later messages are heard, but that lock may have been missed.
    /// Either way the caller says that only the vault's own time limit holds for now.
    pub fn window_changed(&self, window: &ParentWindow) -> Result<(), SessionLockError> {
        let window = window.windows_handle().ok_or(SessionLockError)?;
        let mut current = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(old) = *current else {
            return Ok(());
        };
        // Each request is counted, so the old one is taken back, if its window is still there.
        let _ = raw::session_messages(old, false);
        raw::session_messages(window, true).map_err(|_| SessionLockError)?;
        *current = Some(window);
        // After the registration, so that no lock falls between the two.
        let locked = (self.ask)().map_err(|_| SessionLockError)?;
        self.news.tell(locked);
        Ok(())
    }
}

/// Whether the session is locked now.
fn locked_now() -> io::Result<bool> {
    let (state, flags) = raw::session_state()?;
    means_locked(state, flags)
        .ok_or_else(|| io::Error::other("Windows does not know whether the session is locked"))
}

/// What Windows' answer means: nobody sits at a session that is not active, as in [`locked`]. `None` when
/// it does not know.
fn means_locked(state: i32, flags: i32) -> Option<bool> {
    if state != WTSActive {
        return Some(true);
    }
    match flags.cast_unsigned() {
        WTS_SESSIONSTATE_LOCK => Some(true),
        WTS_SESSIONSTATE_UNLOCK => Some(false),
        _ => None,
    }
}

/// What a message says of the session. Nobody is known to sit at a session that was disconnected (another
/// user signed in, or the remote connection ended) or is being signed out, so these lock too. Coming back
/// to it is no news: where Windows asks for the password, its unlocking is told by itself.
fn locked(number: u32, parameter: usize) -> Option<bool> {
    if number != WM_WTSSESSION_CHANGE {
        return None;
    }
    match u32::try_from(parameter).ok()? {
        WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT | WTS_SESSION_LOGOFF => {
            Some(true)
        }
        WTS_SESSION_UNLOCK => Some(false),
        _ => None,
    }
}

impl SessionLockWatch {
    /// Follows the lock through messages to `window`, a window of this process
    /// ([`SessionLockFeed::window_changed`] when it is replaced).
    ///
    /// # Errors
    ///
    /// [`SessionLockError`] when Windows refuses, or `window` is not one of Windows.
    pub fn at_window(window: &ParentWindow) -> Result<(SessionLockFeed, Self), SessionLockError> {
        let window = window.windows_handle().ok_or(SessionLockError)?;
        raw::session_messages(window, true).map_err(|_| SessionLockError)?;
        let (news, state) = News::new();
        let window = Arc::new(Mutex::new(Some(window)));
        let feed = SessionLockFeed {
            news,
            window: Arc::clone(&window),
            ask: locked_now,
        };
        Ok((feed, Self::new(state, Source(window))))
    }
}

#[cfg(test)]
mod tests {
    use super::super::SessionLockEvent;
    use super::*;

    #[test]
    fn a_session_nobody_sits_at_counts_as_locked() {
        // Locked, disconnected here or from afar, signed out.
        for parameter in [7, 2, 4, 6] {
            assert_eq!(locked(0x02b1, parameter), Some(true), "{parameter}");
        }
        assert_eq!(locked(0x02b1, 8), Some(false));
        // Connected, signed in, and remote control.
        for parameter in [1, 3, 5, 9, usize::MAX] {
            assert_eq!(locked(0x02b1, parameter), None, "{parameter}");
        }
        // Another message.
        assert_eq!(locked(0x0010, 7), None);
    }

    /// A window that gets messages and is never shown; gone with the answer.
    struct TestWindow(isize);

    impl TestWindow {
        fn new() -> Self {
            Self(raw::tests::message_window())
        }

        fn parent(&self) -> ParentWindow {
            ParentWindow::windows(self.0).unwrap()
        }
    }

    impl Drop for TestWindow {
        fn drop(&mut self) {
            raw::tests::destroy_window(self.0);
        }
    }

    #[test]
    fn what_windows_says_of_the_session_now() {
        assert_eq!(means_locked(WTSActive, 0), Some(true));
        assert_eq!(means_locked(WTSActive, 1), Some(false));
        assert_eq!(means_locked(WTSActive, -1), None);
        // Disconnected: nobody sits there, whatever else is said.
        for flags in [0, 1, -1] {
            assert_eq!(means_locked(4, flags), Some(true));
        }
    }

    #[tokio::test]
    async fn a_lock_between_two_windows_is_not_missed() {
        let window = TestWindow::new();
        let (mut feed, mut watch) = SessionLockWatch::at_window(&window.parent()).unwrap();
        feed.ask = || Ok(true);
        feed.window_changed(&window.parent()).unwrap();
        assert_eq!(watch.next().await, Some(SessionLockEvent::Locked));

        // If Windows does not say, the caller learns it, and later messages come all the same.
        feed.ask = || Err(io::Error::other("unknown"));
        assert!(feed.window_changed(&window.parent()).is_err());
        assert_eq!(
            *feed.window.lock().unwrap(),
            window.parent().windows_handle()
        );
        feed.message(0x02b1, 7);
        assert_eq!(watch.next().await, Some(SessionLockEvent::Locked));
    }

    #[test]
    fn the_watch_follows_the_window_that_replaces_the_first() {
        let first = TestWindow::new();
        let (mut feed, watch) = SessionLockWatch::at_window(&first.parent()).unwrap();
        feed.ask = || Ok(false);
        // As Qt does it: the old one is gone by the time the new one is told.
        drop(first);
        let second = TestWindow::new();
        feed.window_changed(&second.parent()).unwrap();
        // The same number may be another window.
        feed.window_changed(&second.parent()).unwrap();
        let number = second.parent().windows_handle();
        assert_eq!(*feed.window.lock().unwrap(), number);
        assert!(feed.window_changed(&ParentWindow::x11(1)).is_err());
        drop(watch);
        assert_eq!(*feed.window.lock().unwrap(), None);
        // Nothing is asked for any more.
        feed.window_changed(&second.parent()).unwrap();
        assert_eq!(*feed.window.lock().unwrap(), None);
    }
}
