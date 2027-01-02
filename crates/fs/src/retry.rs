//! Trying again what another program is in the way of for a moment.
//!
//! On Windows a virus scanner opens every new file, and a rename or removal in that moment is
//! refused. On Linux and macOS nothing of the kind exists, and nothing is ever tried twice.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::error::FsError;
use crate::file::{Doing, passes};

/// The first pause; each is twice the one before, up to [`LONGEST`].
const FIRST: Duration = Duration::from_millis(5);
/// The longest pause.
const LONGEST: Duration = Duration::from_millis(100);

/// How long it is tried. A change is worth more patience than a look: giving it up means telling
/// the user that nothing was saved.
fn patience(doing: Doing) -> Duration {
    match doing {
        Doing::Reading => Duration::from_millis(200),
        Doing::Changing | Doing::RemovingEmptied => Duration::from_secs(1),
    }
}

/// Runs `action` until it succeeds, fails in a way that does not pass, or patience runs out.
pub(crate) fn retry<T>(
    doing: Doing,
    action: impl FnMut() -> Result<T, FsError>,
) -> Result<T, FsError> {
    retry_while(|error| passes(error, doing), patience(doing), action)
}

/// How long a whole task of many reads waits, in all, for other programs that are in the way
/// ([`crate::Folder::with_patience`]). Its clones share it. When it is used up, what is in use is told at
/// once.
#[derive(Debug, Clone)]
pub struct Patience(Arc<Mutex<Duration>>);

impl Patience {
    /// Patience for so long in all.
    #[must_use]
    pub fn new(in_all: Duration) -> Self {
        Self(Arc::new(Mutex::new(in_all)))
    }

    fn left(&self) -> Duration {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&self, used: Duration) {
        let mut left = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *left = left.saturating_sub(used);
    }

    /// As [`retry`] for reading, at most as long as for a single call.
    pub(crate) fn retry<T>(
        &self,
        action: impl FnMut() -> Result<T, FsError>,
    ) -> Result<T, FsError> {
        self.retry_while(|error| passes(error, Doing::Reading), action)
    }

    fn retry_while<T>(
        &self,
        passes: impl Fn(&FsError) -> bool,
        mut action: impl FnMut() -> Result<T, FsError>,
    ) -> Result<T, FsError> {
        // The time a disk takes to answer is not waiting for a program, and costs no patience.
        let first = action();
        if !first.as_ref().is_err_and(&passes) {
            return first;
        }
        let allowed = self.left().min(patience(Doing::Reading));
        if allowed.is_zero() {
            return first;
        }
        let started = Instant::now();
        let result = retry_while(passes, allowed, action);
        self.take(started.elapsed());
        result
    }
}

fn retry_while<T>(
    passes: impl Fn(&FsError) -> bool,
    patience: Duration,
    mut action: impl FnMut() -> Result<T, FsError>,
) -> Result<T, FsError> {
    let started = Instant::now();
    let mut pause = FIRST;
    loop {
        match action() {
            Err(error) if passes(&error) && started.elapsed() + pause <= patience => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(LONGEST);
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn busy() -> FsError {
        FsError::InUse(std::io::ErrorKind::ResourceBusy.into())
    }

    #[test]
    fn what_passes_is_tried_again_and_nothing_else() {
        let in_use = |error: &FsError| matches!(error, FsError::InUse(_));
        let mut left = 2;
        let result = retry_while(in_use, Duration::from_secs(10), || {
            if left == 0 {
                return Ok("done");
            }
            left -= 1;
            Err(busy())
        });
        assert_eq!(result.unwrap(), "done");

        let mut times = 0;
        let result = retry_while(in_use, Duration::from_secs(10), || {
            times += 1;
            Err::<(), _>(FsError::NotFound)
        });
        assert!(matches!(result, Err(FsError::NotFound)));
        assert_eq!(times, 1);
    }

    #[test]
    fn many_that_are_held_share_one_patience() {
        let patience = Patience::new(Duration::from_millis(60));
        let started = Instant::now();
        for _ in 0..200 {
            let result = patience
                .clone()
                .retry_while(|_| true, || Err::<(), _>(busy()));
            assert!(matches!(result, Err(FsError::InUse(_))));
        }
        // 200 times the patience of one call would be 40 seconds.
        assert!(started.elapsed() < Duration::from_secs(20));
        assert!(patience.left() < FIRST * 2, "{patience:?}");
        // What does not pass, and what succeeds, costs none.
        let patience = Patience::new(Duration::from_secs(1));
        let gone = patience.retry_while(|_| false, || Err::<(), _>(FsError::NotFound));
        assert!(matches!(gone, Err(FsError::NotFound)));
        assert_eq!(patience.retry_while(|_| true, || Ok(1)).unwrap(), 1);
        assert_eq!(patience.left(), Duration::from_secs(1));
    }

    #[test]
    fn patience_ends_with_the_error_itself() {
        let started = Instant::now();
        let result = retry_while(|_| true, Duration::from_millis(20), || Err::<(), _>(busy()));
        assert!(matches!(result, Err(FsError::InUse(_))));
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
