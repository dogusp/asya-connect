//! What the system says about a worker's lock, asked from outside
//! ([`Worker::inspect`](crate::Worker::inspect)).
//!
//! It asks for the whole lock, always: it does not know that a test can leave out a part.

use std::io;
use std::os::windows::io::OwnedHandle;

use super::parts::DEMANDED;
use super::raw::{self, Asked, JobLimits, Sid};
use crate::InspectError;

/// Asks about everything that can be asked from outside. The handles are those the worker was
/// started with, so they cannot stand for another process.
pub(crate) fn inspect(
    process: &OwnedHandle,
    thread: &OwnedHandle,
    job: &OwnedHandle,
    container: &Sid,
) -> Result<(), InspectError> {
    let found = ask(process, thread, job, container);
    // Whatever the answers were: about a process that has ended they mean nothing.
    match raw::has_ended(process) {
        Ok(false) => found,
        Ok(true) => Err(InspectError::Ended),
        Err(source) => Err(InspectError::NoAnswer {
            what: "whether it still runs",
            source,
        }),
    }
}

fn ask(
    process: &OwnedHandle,
    thread: &OwnedHandle,
    job: &OwnedHandle,
    container: &Sid,
) -> Result<(), InspectError> {
    let token = raw::process_token(process).map_err(|source| InspectError::NoAnswer {
        what: "its token",
        source,
    })?;
    let token = Asked::Opened(&token);
    judge("it is in no container", raw::is_container(token))?;
    judge(
        "it is in another container",
        raw::container(token).map(|found| found.as_ref() == Some(container)),
    )?;
    judge(
        "its container has capabilities",
        raw::capabilities(token).map(|count| count == 0),
    )?;
    judge(
        "its container is not a less privileged one",
        w1_less_privileged(token),
    )?;
    judge("its token is not restricted", to_nobody(token))?;
    judge("it is not in its job", raw::in_job(process, job))?;
    judge(
        "its job has not the limits it must have",
        JobLimits::of(job).map(JobLimits::hold),
    )?;
    for one in &DEMANDED {
        judge(
            one.name,
            raw::mitigation_policy(Some(process), one.policy).map(|flags| one.in_force(flags)),
        )?;
    }
    judge(
        "its first thread still has the token it started with",
        raw::thread_token(thread).map(|token| token.is_none()),
    )
}

/// Whether a token is restricted to nobody, and to nobody else.
pub(crate) fn to_nobody(token: Asked<'_>) -> io::Result<bool> {
    Ok(raw::restricting(token)? == [Sid::nobody()?])
}

/// Whether the container is a "less privileged" one, as far as this Windows can say: an older one
/// does not know the question. The process token does not rest on it, since it is allowed nothing
/// of what is given to all containers either; it narrows what the start token may read.
///
/// **Rests on W1**: which systems answer, and how.
pub(crate) fn w1_less_privileged(token: Asked<'_>) -> io::Result<bool> {
    Ok(raw::less_privileged(token)?.unwrap_or(true))
}

/// Only a clear "yes" passes.
fn judge(what: &'static str, good: io::Result<bool>) -> Result<(), InspectError> {
    match good {
        Ok(true) => Ok(()),
        Ok(false) => Err(InspectError::NotLocked { what }),
        Err(source) => Err(InspectError::NoAnswer { what, source }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clear_yes_passes() {
        assert!(judge("x", Ok(true)).is_ok());
        assert!(matches!(
            judge("x", Ok(false)),
            Err(InspectError::NotLocked { what: "x" })
        ));
        assert!(matches!(
            judge("x", Err(io::Error::other("no"))),
            Err(InspectError::NoAnswer { what: "x", .. })
        ));
    }

    #[test]
    fn this_process_is_not_restricted_to_nobody() {
        assert!(!to_nobody(Asked::Own).unwrap());
    }
}
