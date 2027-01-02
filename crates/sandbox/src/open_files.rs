//! How many files a worker may have open, which bounds more than files: each descriptor can be sent to
//! another process, or to itself.
//!
//! | | What is limited | Set by |
//! | --- | --- | --- |
//! | Linux | `RLIMIT_NOFILE`, soft and hard | the worker, in [`lock`](crate::lock); [`Worker::inspect`](crate::Worker::inspect) reads it |
//! | macOS | `RLIMIT_NOFILE`, soft and hard | the worker: the highest number below in [`hygiene`](crate::hygiene), its own in [`lock`](crate::lock) |
//! | Windows | nothing: no limit on handles exists, and none of a worker's is counted against the user's other programs. A session's connections are bounded by the relays that the main process makes for it (docs/SSH.md 10.1) | |
//!
//! # Why it is low
//!
//! Every descriptor in flight in an `SCM_RIGHTS` message counts for its user, in all their programs
//! together, and the kernel holds a send back once that count is above the **sender's** own limit
//! (`too_many_unix_fds`, `ETOOMANYREFS`). A worker that was taken over has a stream pair of its own (the
//! signal driver of Tokio), so it can send descriptors to itself, leave them there as long as it lives,
//! and build cycles of them for the kernel's collector (CVE-2021-0920, CVE-2024-26923). Seccomp cannot
//! refuse that; Chrome's renderer accepts the same. What keeps the count below the limits of the
//! user's other programs, usually 1,024, is that every worker's own limit is low. Not lower than 128, as
//! an honest worker's sends fail when the other programs have as many in flight.
//!
//! # What an SSH session's 384 cost
//!
//! It holds what 128 has no room for: 256 connections of its tunnels, 32 of X11, and what every worker has.
//!
//! Workers that were taken over can bring the user's count to 384 then, and past it by what one more
//! message carries (253), instead of to 128 and past it. That is 637 at most and not 384 for each of
//! them, as the kernel compares the count of all with the limit of one. It stays below the 1,024 that
//! programs usually have; a program of the user with a lower limit, and our own workers of 128, can be
//! kept from sending descriptors for as long as such a worker lives. It is a hindrance: nothing can be
//! read or reached by it.

use crate::{LockRole, Lockdown, SessionKind};

/// The most files that a worker may have open which has no reason for more.
pub(crate) const USUAL: u64 = 128;

/// The same for the SSH session at the end of a way (see above).
const SSH: u64 = 384;

/// The highest of them all.
pub(crate) const MOST: u64 = SSH;

/// The most descriptors that one message carries (`SCM_MAX_FD`).
const ONE_MESSAGE: u64 = 253;

// What the text above rests on: all workers together stay below what other programs usually have.
const _: () = assert!(USUAL <= 128 && USUAL <= MOST && MOST + ONE_MESSAGE < 1024);

/// How many files a worker of this role may have open. `session` counts for a session alone.
pub(crate) fn of(role: LockRole, session: SessionKind) -> u64 {
    match role {
        LockRole::Session => session.open_files(),
        LockRole::VaultClient | LockRole::Import => USUAL,
    }
}

impl SessionKind {
    /// How many files such a session may have open after it locked itself in. Windows knows no such
    /// limit.
    pub fn open_files(self) -> u64 {
        match self {
            Self::Ssh => SSH,
            Self::SshHop | Self::Remote => USUAL,
        }
    }
}

impl Lockdown<'_> {
    /// How many files this process may have open.
    #[cfg(unix)]
    pub(crate) fn open_files(&self) -> u64 {
        of(self.role, self.session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_ssh_session_at_the_end_of_a_way_may_have_more() {
        for session in [SessionKind::Ssh, SessionKind::SshHop, SessionKind::Remote] {
            let most = if session == SessionKind::Ssh {
                384
            } else {
                128
            };
            assert_eq!(session.open_files(), most, "{session:?}");
            assert_eq!(of(LockRole::Session, session), most, "{session:?}");
            // Whatever is said of a session means nothing for a helper.
            for role in [LockRole::VaultClient, LockRole::Import] {
                assert_eq!(of(role, session), 128, "{role:?} {session:?}");
            }
            assert!(session.open_files() <= MOST);
        }
        // Who says nothing gets the low one.
        assert_eq!(SessionKind::default().open_files(), USUAL);
    }
}
