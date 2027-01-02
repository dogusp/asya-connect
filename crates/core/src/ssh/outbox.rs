//! What a session has to tell the window, until the window takes it.
//!
//! The window may be slow, and a server may send without end. So nothing that says the same as what already
//! waits is put behind it: a terminal's newest frame is one change, however many came, and so is the log's
//! newest number. Of what remains the worker is responsible for a bounded number: whoever reads from it waits
//! ([`Outbox::room`]) while more than [`MAX_UNTAKEN`] changes wait. What a session says on its own never waits.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use asya_connect_terminal_wire::SessionEvent;
use tokio::sync::Notify;

use super::types::SshChange;

/// How many changes wait before nothing more is read from the worker.
pub(crate) const MAX_UNTAKEN: usize = 256;

#[derive(Debug, Default)]
struct Queue {
    changes: VecDeque<SshChange>,
    /// No more will come.
    over: bool,
    /// Nobody takes them any more.
    gone: bool,
}

#[derive(Debug, Default)]
struct Inner {
    queue: Mutex<Queue>,
    /// Something was put in, or it is over.
    more: Notify,
    /// Something was taken, or nobody takes any more.
    taken: Notify,
}

/// The end that is written to. Clones write to the same one.
#[derive(Debug, Clone, Default)]
pub(crate) struct Outbox {
    inner: Arc<Inner>,
}

/// The end that is read. Dropping it says that nobody listens any more.
#[derive(Debug)]
pub(crate) struct Inbox {
    inner: Arc<Inner>,
}

impl Inner {
    fn with<T>(&self, work: impl FnOnce(&mut Queue) -> T) -> T {
        work(&mut self.queue.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Whether `new` says everything that `waiting` does.
fn replaces(new: &SshChange, waiting: &SshChange) -> bool {
    match (new, waiting) {
        (
            SshChange::Terminal(new, SessionEvent::Frame),
            SshChange::Terminal(waiting, SessionEvent::Frame),
        ) => new == waiting,
        (SshChange::Log(_), SshChange::Log(_)) => true,
        _ => false,
    }
}

impl Outbox {
    pub(crate) fn new() -> (Self, Inbox) {
        let outbox = Self::default();
        let inbox = Inbox {
            inner: Arc::clone(&outbox.inner),
        };
        (outbox, inbox)
    }

    /// Puts a change in. After [`Outbox::end`] nothing more is taken.
    pub(crate) fn put(&self, change: SshChange) {
        let put = self.inner.with(|queue| {
            if queue.over || queue.gone {
                return false;
            }
            // The newest stands where the older one stood, which the window has not seen.
            match queue
                .changes
                .iter_mut()
                .find(|waiting| replaces(&change, waiting))
            {
                Some(waiting) => *waiting = change,
                None => queue.changes.push_back(change),
            }
            true
        });
        if put {
            self.inner.more.notify_one();
        }
    }

    /// Puts the last change in.
    pub(crate) fn end(&self, change: SshChange) {
        self.put(change);
        self.inner.with(|queue| queue.over = true);
        self.inner.more.notify_one();
    }

    /// Waits until the window has taken enough. `false` once nobody takes any more.
    pub(crate) async fn room(&self) -> bool {
        loop {
            let taken = self.inner.taken.notified();
            let (gone, waiting) = self.inner.with(|queue| (queue.gone, queue.changes.len()));
            if gone {
                return false;
            }
            if waiting < MAX_UNTAKEN {
                return true;
            }
            taken.await;
        }
    }

    /// Waits until nobody listens any more.
    pub(crate) async fn unheard(&self) {
        loop {
            let taken = self.inner.taken.notified();
            if self.inner.with(|queue| queue.gone) {
                return;
            }
            taken.await;
        }
    }
}

impl Inbox {
    /// The next change; `None` after the last. Cancel safe.
    pub(crate) async fn next(&mut self) -> Option<SshChange> {
        loop {
            let more = self.inner.more.notified();
            let (change, over) = self
                .inner
                .with(|queue| (queue.changes.pop_front(), queue.over));
            match change {
                Some(change) => {
                    self.inner.taken.notify_waiters();
                    return Some(change);
                }
                None if over => return None,
                None => more.await,
            }
        }
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        let left = self.inner.with(|queue| {
            queue.gone = true;
            std::mem::take(&mut queue.changes)
        });
        self.inner.taken.notify_waiters();
        drop(left);
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_ssh_wire::TerminalId;
    use tokio::time::{Duration, timeout};

    use super::*;

    const SHORT: Duration = Duration::from_millis(50);

    fn frame(id: u8) -> SshChange {
        SshChange::Terminal(TerminalId(id), SessionEvent::Frame)
    }

    fn bell() -> SshChange {
        SshChange::Terminal(TerminalId(0), SessionEvent::Bell)
    }

    #[tokio::test]
    async fn frames_and_the_log_wait_once() {
        let (outbox, mut inbox) = Outbox::new();
        for number in 0..1000 {
            outbox.put(frame(0));
            outbox.put(frame(1));
            outbox.put(SshChange::Log(number));
        }
        assert!(matches!(
            inbox.next().await,
            Some(SshChange::Terminal(TerminalId(0), SessionEvent::Frame))
        ));
        assert!(matches!(
            inbox.next().await,
            Some(SshChange::Terminal(TerminalId(1), SessionEvent::Frame))
        ));
        assert!(matches!(inbox.next().await, Some(SshChange::Log(999))));
        assert!(timeout(SHORT, inbox.next()).await.is_err());
    }

    #[tokio::test]
    async fn the_reader_of_the_worker_waits_for_the_window() {
        let (outbox, mut inbox) = Outbox::new();
        for _ in 0..MAX_UNTAKEN {
            assert!(outbox.room().await);
            outbox.put(bell());
        }
        assert!(timeout(SHORT, outbox.room()).await.is_err());
        let waits = tokio::spawn({
            let outbox = outbox.clone();
            async move { outbox.room().await }
        });
        tokio::task::yield_now().await;
        assert!(inbox.next().await.is_some());
        assert_eq!(
            timeout(SHORT, waits).await.expect("in time").ok(),
            Some(true)
        );
        drop(inbox);
        assert!(!outbox.room().await);
        assert!(timeout(SHORT, outbox.unheard()).await.is_ok());
        outbox.put(bell());
    }

    #[tokio::test]
    async fn nothing_comes_after_the_end() {
        let (outbox, mut inbox) = Outbox::new();
        outbox.end(bell());
        outbox.put(bell());
        assert!(inbox.next().await.is_some());
        assert!(inbox.next().await.is_none());
        assert!(inbox.next().await.is_none());
    }
}
