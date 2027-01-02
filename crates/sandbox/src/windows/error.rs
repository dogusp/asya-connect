//! Why a process could not be locked in on Windows.

use std::io;

/// Why [`lock`](crate::lock) did not lock the process. Whatever it is, the process must report it
/// and end without reading anything.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A part of the lock that the main process must have started this one with is not there.
    #[error("the worker was started without {0}")]
    Missing(&'static str),

    /// The system gave no answer about a part of the lock.
    #[error("the lock could not be verified: Windows does not say anything about {what}")]
    NoAnswer {
        /// Which part.
        what: &'static str,
        /// The error the system returned.
        #[source]
        source: io::Error,
    },

    /// The token that the process started with could not be given up.
    #[error("the token that the worker started with could not be given up")]
    StartToken(#[source] io::Error),

    /// The registry's library could not be made to forget what it opened with that token.
    #[error("keys of the registry that were opened with the token could not be closed")]
    Registry(#[source] io::Error),

    /// The process was given folders. No access list lets a locked worker in, so on Windows the
    /// main process opens its files.
    #[error("a worker cannot use folders on Windows, and was given {0}")]
    Folders(usize),

    /// Something worked that the lock must refuse: there is no lock.
    #[error("the lock does not hold: {0} was not refused")]
    NotRefused(&'static str),

    /// Something failed, but not in the way the lock refuses it, so it says nothing about the lock.
    #[error("the lock could not be verified: {what} failed in another way")]
    OtherFailure {
        /// What was tried.
        what: &'static str,
        /// The error the system returned.
        #[source]
        source: io::Error,
    },
}
