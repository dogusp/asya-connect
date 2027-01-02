//! Waiting for the end of a process with a `kqueue`, which becomes ready to read when it comes.

use std::io;
use std::os::fd::OwnedFd;
use std::ptr::null_mut;

use rustix::event::kqueue::{
    Event, EventFilter, EventFlags, ProcessEvents, UserDefinedFlags, UserFlags, kqueue,
};
use rustix::io::{Errno, FdFlags};
use rustix::process::Pid;

use super::raw;

fn queue() -> io::Result<OwnedFd> {
    let queue = kqueue()?;
    rustix::io::fcntl_setfd(&queue, FdFlags::CLOEXEC)?;
    Ok(queue)
}

/// A `kqueue` that is ready from the end of `pid` on; `None` if it is ending or has ended.
///
/// **Rests on M2**: that `EVFILT_PROC` works for the main process's child, for the parent seen
/// from a worker, and goes on working in there after the lock; and that an async runtime can wait
/// for the `kqueue`. From XNU's source: a process becomes unfindable (`ESRCH`) first, then the
/// event is sent, and only then can it be collected.
pub(crate) fn m2_watch(pid: Pid) -> io::Result<Option<OwnedFd>> {
    let queue = queue()?;
    let ends = EventFilter::Proc {
        pid,
        flags: ProcessEvents::EXIT,
    };
    match raw::add_event(&queue, Event::new(ends, EventFlags::ADD, null_mut())) {
        Ok(()) => Ok(Some(queue)),
        Err(error) if error.raw_os_error() == Some(Errno::SRCH.raw_os_error()) => Ok(None),
        Err(error) => Err(error),
    }
}

/// A `kqueue` that is ready at once, for a process that has ended already.
///
/// **Rests on M2**: that an event of our own which is triggered as it is added makes the `kqueue`
/// ready (so XNU's source says).
pub(crate) fn m2_ended_already() -> io::Result<OwnedFd> {
    let queue = queue()?;
    let now = EventFilter::User {
        ident: 0,
        flags: UserFlags::TRIGGER,
        user_flags: UserDefinedFlags::new(0),
    };
    raw::add_event(&queue, Event::new(now, EventFlags::ADD, null_mut()))?;
    Ok(queue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const LIMIT: Option<Duration> = Some(Duration::from_secs(5));

    #[test]
    fn the_end_of_a_child_makes_the_queue_ready() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = Pid::from_child(&child);
        let queue = m2_watch(pid).unwrap().unwrap();
        assert!(!raw::take_event(&queue, Some(Duration::ZERO)).unwrap());
        child.kill().unwrap();
        assert!(raw::take_event(&queue, LIMIT).unwrap());
        child.wait().unwrap();
        assert!(m2_watch(pid).unwrap().is_none());
    }

    #[test]
    fn a_process_that_has_ended_is_ready_at_once() {
        let queue = m2_ended_already().unwrap();
        assert!(raw::take_event(&queue, Some(Duration::ZERO)).unwrap());
    }
}
