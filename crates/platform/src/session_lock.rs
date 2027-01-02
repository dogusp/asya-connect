//! When the user's session is locked, the vault is locked too. Here is who says so.
//!
//! | Linux | Windows | macOS |
//! | --- | --- | --- |
//! | logind (`Lock`, `LockedHint`, `PrepareForSleep`) and `org.freedesktop.ScreenSaver` | `WM_WTSSESSION_CHANGE` at the window: locked, disconnected, signed out | switching users (documented), the lock of the screen (not documented) |
//!
//! Each of them is asked once, after it was asked to tell, whether the session is locked already.
//!
//! **It is a convenience and no wall.** A desktop that says nothing, or a system that changes what is
//! not documented, leaves the vault open; the vault's own time limit holds all the same. How far the
//! lock can be relied on is a [`LockHeard`], which can change at any time, and the settings say so.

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
    /// The session was locked, or the computer goes to sleep: lock the vault. May come more than once
    /// for one lock.
    Locked,
    /// It was unlocked. The vault stays locked; the user opens it.
    Unlocked,
    /// From now on the lock is heard this well. Comes only when it changed.
    Heard(LockHeard),
}

/// Whether Asya Connect hears of the lock. In order: the later, the better.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LockHeard {
    /// Nothing tells. The vault locks only by its own time limit.
    #[default]
    NotHeard,
    /// Somebody would tell, but only if the desktop's locker reports to them, and nothing shows yet
    /// that it does. A locker that the user starts by hand often reports to nobody.
    IfReported,
    /// It is told: by something known to tell, or that has told already.
    Heard,
}

/// Nothing on this computer says when the session is locked.
#[derive(Debug, thiserror::Error)]
#[error(
    "nothing tells Asya Connect when this computer is locked, so the vault locks only by its time limit"
)]
pub struct SessionLockError;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct State {
    /// How often it was locked.
    locks: u64,
    /// How often it was unlocked after that.
    unlocks: u64,
    locked: bool,
    heard: LockHeard,
}

/// Where the news comes in.
#[derive(Debug)]
struct News(watch::Sender<State>);

impl News {
    fn new() -> (Self, watch::Receiver<State>) {
        let (sender, receiver) = watch::channel(State::default());
        (Self(sender), receiver)
    }

    /// The session is locked, or is not.
    fn tell(&self, locked: bool) {
        self.0.send_if_modified(|state| {
            // Being told again that it is unlocked is no news. Being told again that it is locked is:
            // the vault may have been opened in between.
            let news = locked || state.locked;
            state.locks += u64::from(locked);
            state.unlocks += u64::from(!locked && state.locked);
            state.locked = locked;
            news
        });
    }

    /// The vault is to be locked although the session may not be: the computer goes to sleep.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn lock_once(&self) {
        self.0.send_modify(|state| state.locks += 1);
    }

    fn heard(&self, heard: LockHeard) {
        self.0.send_if_modified(|state| {
            let news = state.heard != heard;
            state.heard = heard;
            news
        });
    }
}

/// Follows the lock of the session. Dropping it stops.
#[derive(Debug)]
pub struct SessionLockWatch {
    state: watch::Receiver<State>,
    /// What [`next`](Self::next) has told.
    seen: State,
    /// What has to live for it.
    _source: sys::Source,
}

impl SessionLockWatch {
    fn new(state: watch::Receiver<State>, source: sys::Source) -> Self {
        // A lock that was told before this counts as news, and how well it is heard is asked for.
        let seen = State {
            heard: state.borrow().heard,
            ..State::default()
        };
        Self {
            state,
            seen,
            _source: source,
        }
    }

    /// How well the lock is heard, as far as [`next`](Self::next) has told.
    #[must_use]
    pub fn heard(&self) -> LockHeard {
        self.seen.heard
    }

    /// The next event. What was not read in time is folded into the latest, but a lock is never lost:
    /// if the session was locked and unlocked meanwhile, [`SessionLockEvent::Locked`] comes first.
    /// `None` when nothing more can come. Cancel safe.
    pub async fn next(&mut self) -> Option<SessionLockEvent> {
        next(&mut self.state, &mut self.seen).await
    }
}

async fn next(state: &mut watch::Receiver<State>, seen: &mut State) -> Option<SessionLockEvent> {
    loop {
        let now = *state.borrow_and_update();
        if now.locks > seen.locks {
            seen.locks = now.locks;
            if now.locked {
                // What was unlocked before this lock is over.
                seen.unlocks = now.unlocks;
            }
            return Some(SessionLockEvent::Locked);
        }
        if now.heard != seen.heard {
            seen.heard = now.heard;
            return Some(SessionLockEvent::Heard(now.heard));
        }
        if now.unlocks > seen.unlocks {
            seen.unlocks = now.unlocks;
            return Some(SessionLockEvent::Unlocked);
        }
        state.changed().await.ok()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_lock_is_never_lost() {
        let (news, mut state) = News::new();
        let mut seen = State::default();
        news.tell(true);
        news.tell(false);
        for event in [SessionLockEvent::Locked, SessionLockEvent::Unlocked] {
            assert_eq!(next(&mut state, &mut seen).await, Some(event));
        }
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
        // Also when whoever told it has gone.
        news.tell(true);
        drop(news);
        assert_eq!(
            next(&mut state, &mut seen).await,
            Some(SessionLockEvent::Locked)
        );
        assert_eq!(next(&mut state, &mut seen).await, None);
    }

    #[tokio::test]
    async fn how_well_it_is_heard_is_told_when_it_changes_and_after_a_lock() {
        let (news, mut state) = News::new();
        let mut seen = State::default();
        news.heard(LockHeard::NotHeard);
        news.heard(LockHeard::IfReported);
        news.heard(LockHeard::Heard);
        news.tell(true);
        assert_eq!(
            next(&mut state, &mut seen).await,
            Some(SessionLockEvent::Locked)
        );
        assert_eq!(
            next(&mut state, &mut seen).await,
            Some(SessionLockEvent::Heard(LockHeard::Heard))
        );
        news.heard(LockHeard::Heard);
        drop(news);
        assert_eq!(next(&mut state, &mut seen).await, None);
    }

    /// Going to sleep says nothing of the session, so its being unlocked comes as it would have.
    #[tokio::test]
    async fn going_to_sleep_locks() {
        let (news, mut state) = News::new();
        let mut seen = State::default();
        news.lock_once();
        assert_eq!(
            next(&mut state, &mut seen).await,
            Some(SessionLockEvent::Locked)
        );
        news.lock_once();
        assert_eq!(
            next(&mut state, &mut seen).await,
            Some(SessionLockEvent::Locked)
        );
    }

    #[test]
    fn the_better_answer_is_the_greater() {
        assert!(LockHeard::Heard > LockHeard::IfReported);
        assert!(LockHeard::IfReported > LockHeard::NotHeard);
    }
}
