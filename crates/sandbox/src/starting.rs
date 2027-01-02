//! One process is started at a time, where that matters.
//!
//! On Windows a handle can be inherited or not, and a program that is started in the ordinary way
//! inherits **every** one that can. For the moment of a worker's start its end of the channel is
//! such a handle, and a program that another thread starts in that moment would get it: it could
//! read what the main process tells the worker, the credential too. So whoever starts a program
//! takes this lock first. [`WorkerCommand::spawn`](crate::WorkerCommand::spawn) takes it itself.
//!
//! Linux and macOS mark descriptors as they are made, and there nobody waits.

use std::sync::{Mutex, MutexGuard, PoisonError};

static STARTING: Mutex<()> = Mutex::new(());

/// While this lives, this process starts no worker. Made by [`starting`].
#[must_use = "the lock is given back when this is dropped"]
#[derive(Debug)]
pub struct Starting {
    /// `None` where nothing has to wait.
    _lock: Option<MutexGuard<'static, ()>>,
}

/// Waits until no worker is being started, and keeps it so until the answer is dropped.
///
/// Every part of Asya Connect that starts a program by another way than
/// [`WorkerCommand::spawn`](crate::WorkerCommand::spawn) calls this before, and drops the answer as
/// soon as the program has been started; it does not wait for the program's end meanwhile. Never
/// call `spawn` while holding it: on Windows that would wait for ever. It blocks for as long as a
/// start takes, so call it where starting a program is allowed as well.
pub fn starting() -> Starting {
    Starting {
        // A panic in the middle of a start leaves nothing behind that the next one could trip on.
        _lock: cfg!(windows).then(|| STARTING.lock().unwrap_or_else(PoisonError::into_inner)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_can_be_taken_again() {
        drop(starting());
        drop(starting());
    }

    #[test]
    fn a_panic_during_a_start_does_not_stop_the_next_one() {
        let panicked = std::thread::spawn(|| {
            let _starting = starting();
            panic!("made up");
        })
        .join();
        assert!(panicked.is_err());
        drop(starting());
    }
}
