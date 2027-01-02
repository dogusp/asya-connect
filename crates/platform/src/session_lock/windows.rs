//! Windows: messages to the main window. The window belongs to the toolkit, so the application hands
//! every native message to [`SessionLockFeed::message`] (Qt's native event filter).
//!
//! Windows sends them to a window and not to a program. Qt destroys the window and makes another one when
//! some of its properties change, and then nothing would come any more: the application calls
//! [`SessionLockFeed::window_changed`] whenever the window has another number. Each time they were asked
//! for, it is also asked whether the session is locked already, so only a session that was locked and
//! unlocked again in between goes unnoticed.
//!
//! Windows refuses while its service for sessions (`TermService`) is not up yet, as it can be for a
//! program that starts when the user signs in. So what failed is tried again until it works.

use std::io;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK, WTSActive,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
    WTS_SESSION_LOGOFF, WTS_SESSION_UNLOCK,
};

use super::{LockHeard, News, SessionLockError, SessionLockWatch};
use crate::raw;
use crate::values::ParentWindow;

/// How long after a failure it is tried again; twice as long each time, up to [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// What Windows is asked, in tests something else.
#[derive(Debug, Clone, Copy)]
struct Windows {
    /// Asks for the messages to a window, or ends them.
    messages: fn(NonZeroU32, bool) -> io::Result<()>,
    /// Whether the session is locked now.
    locked: fn() -> io::Result<bool>,
}

/// The window that is to get the messages.
#[derive(Debug, Default)]
struct Window {
    number: Option<NonZeroU32>,
    /// Whether Windows said that it sends them.
    asked: bool,
    /// The watch was dropped.
    over: bool,
}

#[derive(Debug)]
struct Shared {
    news: News,
    window: Mutex<Window>,
    windows: Windows,
    /// Told when something failed that is to be tried again.
    failed: Notify,
}

impl Shared {
    fn window(&self) -> MutexGuard<'_, Window> {
        self.window.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks for the messages, if that is still to be done, and whether the session is locked. Without an
    /// answer to both nothing is counted on. `Ok` also when there is no window to ask for.
    fn ask(&self) -> Result<(), SessionLockError> {
        let mut window = self.window();
        let Some(number) = window.number.filter(|_| !window.over) else {
            return Ok(());
        };
        let asked = window.asked || (self.windows.messages)(number, true).is_ok();
        window.asked = asked;
        // After the messages were asked for, so that no lock falls between the two.
        let locked = asked.then(|| (self.windows.locked)().ok()).flatten();
        let Some(locked) = locked else {
            self.news.heard(LockHeard::NotHeard);
            return Err(SessionLockError);
        };
        self.news.tell(locked);
        self.news.heard(LockHeard::Heard);
        Ok(())
    }

    /// Goes on with `number` in the place of the window before.
    fn replace(&self, number: Option<NonZeroU32>) -> Result<(), SessionLockError> {
        {
            let mut window = self.window();
            if window.over {
                return Err(SessionLockError);
            }
            // Each request is counted, so the old one is taken back, if its window is still there.
            if let Some(old) = window.number.filter(|_| window.asked) {
                let _ = (self.windows.messages)(old, false);
            }
            window.number = number;
            window.asked = false;
        }
        if number.is_none() {
            self.news.heard(LockHeard::NotHeard);
            return Err(SessionLockError);
        }
        self.ask().inspect_err(|_| self.failed.notify_one())
    }
}

/// Tries again what failed, until the watch is dropped.
async fn try_again(shared: Arc<Shared>) {
    loop {
        shared.failed.notified().await;
        let mut wait = FIRST_WAIT;
        loop {
            tokio::time::sleep(wait).await;
            let again = Arc::clone(&shared);
            // It asks a service, which may not answer at once.
            let done = tokio::task::spawn_blocking(move || again.ask()).await;
            if matches!(done, Ok(Ok(()))) {
                break;
            }
            wait = (wait * 2).min(LONGEST_WAIT);
        }
    }
}

/// Asks Windows for the messages as long as it lives.
#[derive(Debug)]
pub(super) struct Source {
    shared: Arc<Shared>,
    again: JoinHandle<()>,
}

impl Drop for Source {
    fn drop(&mut self) {
        self.again.abort();
        let mut window = self.shared.window();
        window.over = true;
        if let Some(number) = window.number.take().filter(|_| window.asked) {
            // The window may be gone already, and its messages with it.
            let _ = (self.shared.windows.messages)(number, false);
        }
    }
}

/// Where the application puts the window's messages.
#[derive(Debug)]
pub struct SessionLockFeed(Arc<Shared>);

impl SessionLockFeed {
    /// Looks at one native message: its number and its `wParam`. All but one kind are ignored.
    pub fn message(&self, number: u32, parameter: usize) {
        if let Some(locked) = locked(number, parameter) {
            self.0.news.tell(locked);
        }
    }

    /// Goes on with another window, which the toolkit made in the place of the first. To be called also
    /// when the new one has the number of the old: the old one's messages ended with it.
    ///
    /// # Errors
    ///
    /// [`SessionLockError`] when nothing is heard for now: Windows refused, or did not say whether the
    /// session was locked meanwhile. Both are tried again, and the watch tells when it worked
    /// ([`SessionLockEvent::Heard`](super::SessionLockEvent::Heard)). Also when `window` is none or not
    /// one of Windows, and after the watch was dropped; then nothing is tried again.
    pub fn window_changed(&self, window: Option<&ParentWindow>) -> Result<(), SessionLockError> {
        self.0
            .replace(window.and_then(ParentWindow::windows_handle))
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
    /// ([`SessionLockFeed::window_changed`] when it is replaced, or when there was none yet). If Windows
    /// refuses, that is tried again; [`SessionLockWatch::heard`] says how things are.
    ///
    /// # Panics
    ///
    /// Outside of a Tokio runtime, which what is tried again runs on.
    pub fn at_window(window: Option<&ParentWindow>) -> (SessionLockFeed, Self) {
        Self::asking(
            window,
            Windows {
                messages: raw::session_messages,
                locked: locked_now,
            },
        )
    }

    fn asking(window: Option<&ParentWindow>, windows: Windows) -> (SessionLockFeed, Self) {
        let (news, state) = News::new();
        let shared = Arc::new(Shared {
            news,
            window: Mutex::default(),
            windows,
            failed: Notify::new(),
        });
        let feed = SessionLockFeed(Arc::clone(&shared));
        // What failed is told through `heard`.
        let _ = feed.window_changed(window);
        let source = Source {
            again: tokio::spawn(try_again(Arc::clone(&shared))),
            shared,
        };
        (feed, Self::new(state, source))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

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

    /// A Windows that answers this.
    fn of_windows(
        messages: fn(NonZeroU32, bool) -> io::Result<()>,
        locked: fn() -> io::Result<bool>,
    ) -> Windows {
        Windows { messages, locked }
    }

    async fn next(watch: &mut SessionLockWatch) -> Option<SessionLockEvent> {
        tokio::time::timeout(Duration::from_secs(20), watch.next())
            .await
            .expect("an event in time")
    }

    #[tokio::test]
    async fn a_session_that_is_locked_already_is_told() {
        let window = TestWindow::new();
        let windows = of_windows(raw::session_messages, || Ok(true));
        let (feed, mut watch) = SessionLockWatch::asking(Some(&window.parent()), windows);
        assert_eq!(watch.heard(), LockHeard::Heard);
        assert_eq!(next(&mut watch).await, Some(SessionLockEvent::Locked));
        // And again with each new window, as it may have been opened in between.
        feed.window_changed(Some(&window.parent())).unwrap();
        assert_eq!(next(&mut watch).await, Some(SessionLockEvent::Locked));
    }

    #[tokio::test]
    async fn without_an_answer_it_is_not_heard_and_later_messages_count_all_the_same() {
        let window = TestWindow::new();
        let windows = of_windows(raw::session_messages, || Err(io::Error::other("unknown")));
        let (feed, mut watch) = SessionLockWatch::asking(Some(&window.parent()), windows);
        assert_eq!(watch.heard(), LockHeard::NotHeard);
        assert!(feed.window_changed(Some(&window.parent())).is_err());
        assert!(feed.0.window().asked);
        feed.message(0x02b1, 7);
        assert_eq!(next(&mut watch).await, Some(SessionLockEvent::Locked));
    }

    #[tokio::test]
    async fn what_windows_refuses_is_tried_again() {
        static REFUSALS: AtomicU32 = AtomicU32::new(3);
        fn refuses_at_first(_: NonZeroU32, wanted: bool) -> io::Result<()> {
            let left = REFUSALS.load(Ordering::SeqCst);
            if !wanted || left == 0 {
                return Ok(());
            }
            REFUSALS.store(left - 1, Ordering::SeqCst);
            Err(io::Error::other("the service is not up"))
        }
        let window = ParentWindow::windows(0x1234).unwrap();
        let windows = of_windows(refuses_at_first, || Ok(false));
        let (feed, mut watch) = SessionLockWatch::asking(Some(&window), windows);
        assert_eq!(watch.heard(), LockHeard::NotHeard);
        // Also after another window failed.
        assert!(feed.window_changed(Some(&window)).is_err());
        assert_eq!(
            next(&mut watch).await,
            Some(SessionLockEvent::Heard(LockHeard::Heard))
        );
        assert_eq!(REFUSALS.load(Ordering::SeqCst), 0);
        assert!(feed.0.window().asked);
    }

    /// The window may come only later, and it is followed then.
    #[tokio::test]
    async fn the_first_window_may_come_later() {
        let windows = of_windows(|_, _| Ok(()), || Ok(false));
        let (feed, mut watch) = SessionLockWatch::asking(None, windows);
        assert_eq!(watch.heard(), LockHeard::NotHeard);
        let window = ParentWindow::windows(0x1234).unwrap();
        feed.window_changed(Some(&window)).unwrap();
        assert_eq!(
            next(&mut watch).await,
            Some(SessionLockEvent::Heard(LockHeard::Heard))
        );
    }

    #[tokio::test]
    async fn the_watch_follows_the_window_that_replaces_the_first() {
        let first = TestWindow::new();
        let windows = of_windows(raw::session_messages, || Ok(false));
        let (feed, watch) = SessionLockWatch::asking(Some(&first.parent()), windows);
        // As Qt does it: the old one is gone by the time the new one is told.
        drop(first);
        let second = TestWindow::new();
        feed.window_changed(Some(&second.parent())).unwrap();
        // The same number may be another window.
        feed.window_changed(Some(&second.parent())).unwrap();
        assert_eq!(feed.0.window().number, second.parent().windows_handle());
        assert!(feed.window_changed(Some(&ParentWindow::x11(1))).is_err());
        assert!(feed.window_changed(None).is_err());
        feed.window_changed(Some(&second.parent())).unwrap();
        drop(watch);
        assert_eq!(feed.0.window().number, None);
        // Nothing is asked for any more, and nobody is told that it is.
        assert!(feed.window_changed(Some(&second.parent())).is_err());
        assert_eq!(feed.0.window().number, None);
    }
}
