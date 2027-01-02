//! When the user's session is locked, the vault is locked too. Here is who says so.
//!
//! | Linux | Windows | macOS |
//! | --- | --- | --- |
//! | logind (`Lock`, `LockedHint`) and `org.freedesktop.ScreenSaver` | `WM_WTSSESSION_CHANGE` at the window: locked, disconnected, signed out | switching users (documented), the lock of the screen (not documented) |
//!
//! **It is a convenience and no wall.** A desktop that says nothing, or a system that changes what is
//! not documented, leaves the vault open; the vault's own time limit holds all the same. If nothing at
//! all can be heard that is a [`SessionLockError`], and the settings say so.

use tokio::sync::watch;

#[cfg_attr(target_os = "linux", path = "session_lock/linux.rs")]
#[cfg_attr(target_os = "macos", path = "session_lock/macos.rs")]
#[cfg_attr(windows, path = "session_lock/windows.rs")]
mod sys;

#[cfg(windows)]
pub use sys::SessionLockFeed;

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLockEvent {
    /// The session was locked: lock the vault. May come more than once for one lock.
    Locked,
    /// It was unlocked. The vault stays locked; the user opens it.
    Unlocked,
}

/// Nothing on this computer says when the session is locked.
#[derive(Debug, thiserror::Error)]
#[error(
    "nothing tells Asya Connect when this computer is locked, so the vault locks only by its time limit"
)]
pub struct SessionLockError;

#[derive(Debug, Clone, Copy, Default)]
struct State {
    /// How often it was locked.
    locks: u64,
    locked: bool,
}

/// Where the news comes in.
#[derive(Debug)]
struct News(watch::Sender<State>);

impl News {
    fn new() -> (Self, watch::Receiver<State>) {
        let (sender, receiver) = watch::channel(State::default());
        (Self(sender), receiver)
    }

    fn tell(&self, locked: bool) {
        self.0.send_if_modified(|state| {
            // Being told again that it is unlocked is no news. Being told again that it is locked is:
            // the vault may have been opened in between.
            let news = locked || state.locked;
            state.locked = locked;
            state.locks += u64::from(locked);
            news
        });
    }
}

/// Follows the lock of the session. Dropping it stops.
#[derive(Debug)]
pub struct SessionLockWatch {
    state: watch::Receiver<State>,
    seen: u64,
    /// What has to live for it.
    _source: sys::Source,
}

impl SessionLockWatch {
    fn new(state: watch::Receiver<State>, source: sys::Source) -> Self {
        Self {
            state,
            seen: 0,
            _source: source,
        }
    }

    /// The next event. What was not read in time is folded into the latest, but a lock is never lost:
    /// if the session was locked and unlocked meanwhile, that is [`SessionLockEvent::Locked`]. `None`
    /// when nothing more can come. Cancel safe.
    pub async fn next(&mut self) -> Option<SessionLockEvent> {
        next(&mut self.state, &mut self.seen).await
    }
}

async fn next(state: &mut watch::Receiver<State>, seen: &mut u64) -> Option<SessionLockEvent> {
    state.changed().await.ok()?;
    let state = *state.borrow_and_update();
    if state.locks > *seen {
        *seen = state.locks;
        Some(SessionLockEvent::Locked)
    } else {
        Some(SessionLockEvent::Unlocked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_lock_is_never_lost() {
        let (news, mut state) = News::new();
        let mut seen = 0;
        news.tell(true);
        news.tell(false);
        assert_eq!(
            next(&mut state, &mut seen).await,
            Some(SessionLockEvent::Locked)
        );
        news.tell(false);
        news.tell(true);
        assert_eq!(
            next(&mut state, &mut seen).await,
            Some(SessionLockEvent::Locked)
        );
        news.tell(true);
        assert_eq!(
            next(&mut state, &mut seen).await,
            Some(SessionLockEvent::Locked)
        );
        news.tell(false);
        assert_eq!(
            next(&mut state, &mut seen).await,
            Some(SessionLockEvent::Unlocked)
        );
        drop(news);
        assert_eq!(next(&mut state, &mut seen).await, None);
    }
}
