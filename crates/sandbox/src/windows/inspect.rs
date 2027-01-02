//! What the system says about a worker's lock, asked from outside
//! ([`Worker::inspect`](crate::Worker::inspect)).
//!
//! It asks for the whole lock, always: it does not know that a test can leave out a part.

use std::io;
use std::os::windows::io::OwnedHandle;

use super::parts::DEMANDED;
use super::raw::{self, Asked, JobLimits, Sid};
use crate::InspectError;

/// Asks about everything that can be asked from outside. Whether the start token is gone is asked of
/// the **first thread alone**, which is the only one that was given it. A worker that has been taken
/// over could have let another thread act with it before it was locked in, but then it could have
/// kept it in other ways too; that the worker gives it up before it reads anything a server wrote is
/// what counts, and [`lock`](crate::lock) is where that happens. The handles are those the worker was
/// started with, so they cannot stand for another process. `memory` is what its role may take.
pub(crate) fn inspect(
    process: &OwnedHandle,
    thread: &OwnedHandle,
    job: &OwnedHandle,
    container: &Sid,
    memory: u64,
) -> Result<(), InspectError> {
    let found = ask(process, thread, job, container, memory);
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
    memory: u64,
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
        raw::less_privileged(token).map(w1_may_be_less_privileged),
    )?;
    judge("its token is not restricted", to_nobody(token))?;
    judge("it is not in its job", raw::in_job(process, job))?;
    judge(
        "its job has not the limits it must have",
        JobLimits::of(job).map(|limits| limits.hold(memory)),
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

/// Whether the system's answer lets a container pass for a "less privileged" one. An older Windows
/// does not know the question (`None`), and then it passes: the process token does not rest on it,
/// since it is allowed nothing of what is given to all containers either; it narrows what the start
/// token may read. The worker reports whether it was told
/// ([`WindowsFacts::SAID_LESS_PRIVILEGED`](crate::WindowsFacts::SAID_LESS_PRIVILEGED)).
///
/// **Rests on W1**: which systems answer, and how.
pub(crate) fn w1_may_be_less_privileged(said: Option<bool>) -> bool {
    said != Some(false)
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
    fn only_a_no_speaks_against_a_less_privileged_container() {
        assert!(w1_may_be_less_privileged(Some(true)));
        assert!(w1_may_be_less_privileged(None));
        assert!(!w1_may_be_less_privileged(Some(false)));
    }

    #[test]
    fn this_process_is_not_restricted_to_nobody() {
        assert!(!to_nobody(Asked::Own).unwrap());
    }
}
