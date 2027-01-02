//! When the user's session is locked, the vault is locked too. Here is who says so.
//!
//! | Linux | Windows | macOS |
//! | --- | --- | --- |
//! | logind (`Lock`, `LockedHint`, `PrepareForSleep`) and `org.freedesktop.ScreenSaver` | `WM_WTSSESSION_CHANGE` at the window: locked, disconnected, signed out | switching users (documented), the lock of the screen (not documented) |
//!
//! That the computer goes to sleep is heard on its own, as another part of the system tells it:
//!
//! | Linux | Windows | macOS |
//! | --- | --- | --- |
//! | logind (`PrepareForSleep`) | `WM_POWERBROADCAST` at the window, asked for with `RegisterSuspendResumeNotification` | `NSWorkspaceWillSleepNotification` |
//!
//! On Windows and macOS the system waits for an answer before it sleeps, and it gets one once the vault
//! was locked, or after [`BEFORE_SLEEP`], so that hibernation writes no key to the disk. (A vault with
//! changes that are still to be saved may need longer.) logind waits for nobody who did not ask it to,
//! which Asya Connect does not do yet; there the lock may be carried out only at waking up.
//!
//! Each of them is asked once, after it was asked to tell, whether the session is locked already.
//!
//! **It is a convenience and no wall.** A desktop that says nothing, or a system that changes what is
//! not documented, leaves the vault open; the vault's own time limit holds all the same. How far the
//! lock can be relied on is a [`LockHeard`], which can change at any time, and the settings say so. Sleep
//! has one of its own ([`SessionLockWatch::sleep_heard`]).

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::watch;

#[cfg_attr(target_os = "linux", path = "session_lock/linux.rs")]
#[cfg_attr(target_os = "macos", path = "session_lock/macos.rs")]
#[cfg_attr(windows, path = "session_lock/windows.rs")]
mod sys;

#[cfg(windows)]
pub use sys::SessionLockFeed;

/// How long the system is kept from sleeping for the vault's lock, which needs a moment. Windows gives
/// each program about two seconds.
#[cfg_attr(target_os = "linux", allow(dead_code))]
const BEFORE_SLEEP: Duration = Duration::from_secs(1);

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

/// Whether Asya Connect hears of the lock, or of the computer going to sleep. In order: the later, the
/// better.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LockHeard {
    /// Nothing tells. The vault locks only by its own time limit.
    #[default]
    NotHeard,
    /// Somebody would tell, but only if the desktop's locker reports to them, and nothing shows yet
    /// that it does. A locker that the user starts by hand often reports to nobody. Of sleep: Windows
    /// did not take the request to tell, and then tells only on some computers.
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

/// Up to which lock the application has carried out what it was told.
#[derive(Debug, Default)]
struct CarriedOut {
    locks: Mutex<u64>,
    more: Condvar,
}

impl CarriedOut {
    fn up_to(&self, locks: u64) {
        let mut done = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
        if locks > *done {
            *done = locks;
            self.more.notify_all();
        }
    }

    /// Waits until the lock with the number `locks` was carried out; whether it was within `limit`.
    fn wait(&self, locks: u64, limit: Duration) -> bool {
        let done = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
        let (_done, timeout) = self
            .more
            .wait_timeout_while(done, limit, |done| *done < locks)
            .unwrap_or_else(PoisonError::into_inner);
        !timeout.timed_out()
    }
}

/// The application's side of [`CarriedOut`]: once it is gone, nobody waits for it.
#[derive(Debug)]
struct Following(Arc<CarriedOut>);

impl Drop for Following {
    fn drop(&mut self) {
        self.0.up_to(u64::MAX);
    }
}

/// Where the news comes in.
#[derive(Debug)]
struct News {
    state: watch::Sender<State>,
    /// How well it is heard that the computer goes to sleep.
    sleep: watch::Sender<LockHeard>,
    carried_out: Arc<CarriedOut>,
}

/// Where it comes out.
#[derive(Debug)]
struct Told {
    state: watch::Receiver<State>,
    sleep: watch::Receiver<LockHeard>,
    following: Following,
}

impl News {
    fn new() -> (Self, Told) {
        let (state, told) = watch::channel(State::default());
        let (sleep, sleep_told) = watch::channel(LockHeard::default());
        let carried_out = Arc::<CarriedOut>::default();
        let following = Following(Arc::clone(&carried_out));
        (
            Self {
                state,
                sleep,
                carried_out,
            },
            Told {
                state: told,
                sleep: sleep_told,
                following,
            },
        )
    }

    /// The session is locked, or is not.
    fn tell(&self, locked: bool) {
        self.state.send_if_modified(|state| {
            // Being told again that it is unlocked is no news. Being told again that it is locked is:
            // the vault may have been opened in between.
            let news = locked || state.locked;
            state.locks += u64::from(locked);
            state.unlocks += u64::from(!locked && state.locked);
            state.locked = locked;
            news
        });
    }

    /// The vault is to be locked although the session may not be: the computer goes to sleep. The number
    /// of this lock.
    fn lock_once(&self) -> u64 {
        let mut number = 0;
        self.state.send_modify(|state| {
            state.locks += 1;
            number = state.locks;
        });
        number
    }

    /// The same where the system sleeps only after this returned: once it was carried out, or after
    /// `limit`. Never on a thread of the runtime, which has to carry it out.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    fn lock_before_sleep(&self, limit: Duration) {
        let number = self.lock_once();
        // When the time is over the system sleeps all the same; the lock is carried out at waking up.
        let _ = self.carried_out.wait(number, limit);
    }

    /// How well it is heard from now on that the computer goes to sleep.
    fn sleep_heard(&self, heard: LockHeard) {
        self.sleep.send_if_modified(|now| {
            let news = *now != heard;
            *now = heard;
            news
        });
    }

    fn heard(&self, heard: LockHeard) {
        self.state.send_if_modified(|state| {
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
    sleep: watch::Receiver<LockHeard>,
    following: Following,
    /// What has to live for it.
    _source: sys::Source,
}

impl SessionLockWatch {
    fn new(told: Told, source: sys::Source) -> Self {
        let Told {
            state,
            sleep,
            following,
        } = told;
        // A lock that was told before this counts as news, and how well it is heard is asked for.
        let seen = State {
            heard: state.borrow().heard,
            ..State::default()
        };
        Self {
            state,
            seen,
            sleep,
            following,
            _source: source,
        }
    }

    /// How well the lock is heard, as far as [`next`](Self::next) has told.
    #[must_use]
    pub fn heard(&self) -> LockHeard {
        self.seen.heard
    }

    /// How well it is heard that the computer goes to sleep, now and whenever it changes. Sleep itself
    /// comes as [`SessionLockEvent::Locked`].
    #[must_use]
    pub fn sleep_heard(&self) -> watch::Receiver<LockHeard> {
        self.sleep.clone()
    }

    /// The next event. Calling it says that the one before was carried out: a computer that goes to
    /// sleep waits for that. What was not read in time is folded into the latest, but a lock is never lost:
    /// if the session was locked and unlocked meanwhile, [`SessionLockEvent::Locked`] comes first.
    /// `None` when nothing more can come. Cancel safe.
    pub async fn next(&mut self) -> Option<SessionLockEvent> {
        self.following.0.up_to(self.seen.locks);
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
        let (news, Told { mut state, .. }) = News::new();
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
        let (news, Told { mut state, .. }) = News::new();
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
        let (news, Told { mut state, .. }) = News::new();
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

    /// The system sleeps once the lock was carried out, and that is only known when the next event is
    /// asked for.
    #[test]
    fn going_to_sleep_waits_for_the_lock() {
        let (news, told) = News::new();
        let number = news.lock_once();
        assert!(!news.carried_out.wait(number, Duration::from_millis(20)));
        let waiting = std::thread::spawn({
            let carried_out = Arc::clone(&news.carried_out);
            move || carried_out.wait(number, Duration::from_secs(20))
        });
        told.following.0.up_to(number);
        assert!(waiting.join().unwrap());
        // An earlier number takes nothing back.
        told.following.0.up_to(0);
        assert!(news.carried_out.wait(number, Duration::ZERO));
        // And nobody waits for an application that no longer follows.
        let later = news.lock_once();
        assert!(!news.carried_out.wait(later, Duration::ZERO));
        drop(told);
        assert!(news.carried_out.wait(later, Duration::ZERO));
    }

    #[test]
    fn how_well_sleep_is_heard_is_told_apart_from_the_lock() {
        let (news, mut told) = News::new();
        assert_eq!(*told.sleep.borrow_and_update(), LockHeard::NotHeard);
        news.sleep_heard(LockHeard::NotHeard);
        assert!(!told.sleep.has_changed().unwrap());
        news.sleep_heard(LockHeard::Heard);
        assert!(told.sleep.has_changed().unwrap());
        assert_eq!(*told.sleep.borrow_and_update(), LockHeard::Heard);
        assert!(!told.state.has_changed().unwrap());
    }

    #[test]
    fn the_better_answer_is_the_greater() {
        assert!(LockHeard::Heard > LockHeard::IfReported);
        assert!(LockHeard::IfReported > LockHeard::NotHeard);
    }
}
