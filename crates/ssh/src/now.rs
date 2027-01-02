//! What is done at once or not at all, and how often.

use std::pin::Pin;
use std::task::{Context, Waker};
use std::time::Duration;

use tokio::time::Instant;

/// Polls `work` one time and gives it up if it is not finished. For a word to russh that is not worth
/// waiting for: during a key exchange it takes none.
pub(crate) fn poll_once<F: Future + ?Sized>(work: Pin<&mut F>) -> Option<F::Output> {
    match work.poll(&mut Context::from_waker(Waker::noop())) {
        std::task::Poll::Ready(done) => Some(done),
        std::task::Poll::Pending => None,
    }
}

/// Lets something through once in a while.
#[derive(Debug)]
pub(crate) struct Pace {
    every: Duration,
    next: Option<Instant>,
}

impl Pace {
    pub(crate) fn new(every: Duration) -> Self {
        Self { every, next: None }
    }

    /// Whether it may be done now; if so, the time counts anew.
    pub(crate) fn may(&mut self, now: Instant) -> bool {
        if self.next.is_some_and(|next| now < next) {
            return false;
        }
        self.next = Some(now + self.every);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;

    use super::*;

    #[test]
    fn once_is_once() {
        assert_eq!(poll_once(pin!(async { 7 })), Some(7));
        assert_eq!(poll_once(pin!(std::future::pending::<()>())), None);
    }

    #[test]
    fn the_pace_is_kept() {
        let start = Instant::now();
        let mut pace = Pace::new(Duration::from_secs(1));
        assert!(pace.may(start));
        assert!(!pace.may(start + Duration::from_millis(999)));
        assert!(pace.may(start + Duration::from_secs(1)));
    }
}
