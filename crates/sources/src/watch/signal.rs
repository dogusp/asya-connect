//! From the thread or queue on which the system reports changes to the task that waits for them.

use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

use super::Notice;

/// What was reported and not taken yet. However much is reported, it is one notice.
#[derive(Debug, Default)]
pub(super) struct Signal {
    state: Mutex<State>,
    given: Notify,
}

#[derive(Debug, Default)]
struct State {
    notice: Option<Notice>,
    ended: bool,
}

impl Signal {
    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing in here is left half changed by a panic.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Something changed. An overflow is never weakened to a change.
    pub(super) fn give(&self, notice: Notice) {
        {
            let mut state = self.state();
            if state.notice != Some(Notice::Overflow) {
                state.notice = Some(notice);
            }
        }
        self.given.notify_one();
    }

    /// Nothing more comes: the folder is gone, or the system stopped reporting. That is a change
    /// too.
    pub(super) fn end(&self) {
        self.state().ended = true;
        self.give(Notice::Changed);
    }

    pub(super) fn has_ended(&self) -> bool {
        self.state().ended
    }

    /// Waits for a notice and takes it. Dropped before it is ready, it has taken none.
    pub(super) async fn next(&self) -> Notice {
        loop {
            if let Some(notice) = self.state().notice.take() {
                return notice;
            }
            // A notice given since the look above has left a permit, and this returns at once.
            self.given.notified().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    async fn waits(signal: &Signal) -> bool {
        tokio::time::timeout(Duration::from_millis(20), signal.next())
            .await
            .is_err()
    }

    #[tokio::test]
    async fn much_that_is_reported_is_one_notice() {
        let signal = Signal::default();
        assert!(waits(&signal).await);
        for notice in [Notice::Changed, Notice::Overflow, Notice::Changed] {
            signal.give(notice);
        }
        assert_eq!(signal.next().await, Notice::Overflow);
        assert!(waits(&signal).await);
    }

    #[tokio::test]
    async fn a_wait_given_up_takes_nothing() {
        let signal = Arc::new(Signal::default());
        assert!(waits(&signal).await);
        let from = Arc::clone(&signal);
        std::thread::spawn(move || from.give(Notice::Changed))
            .join()
            .unwrap();
        assert_eq!(signal.next().await, Notice::Changed);
    }

    #[tokio::test]
    async fn an_end_is_told_once_and_stays() {
        let signal = Signal::default();
        assert!(!signal.has_ended());
        signal.end();
        assert_eq!(signal.next().await, Notice::Changed);
        assert!(signal.has_ended());
        assert!(waits(&signal).await);
    }
}
