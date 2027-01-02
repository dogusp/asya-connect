//! Ending this worker when the main process ends. macOS has no `PR_SET_PDEATHSIG`, and a worker in
//! a long computation does not read its channel, whose end is the other sign.

use std::io;
use std::os::fd::{AsRawFd, RawFd};

use rustix::io::Errno;
use rustix::process::{Pid, getppid};

use super::error::Error;
use super::{raw, watch};

/// The exit code when the main process has ended: as when it closes the channel.
const PARENT_ENDED: i32 = 0;
/// The exit code when it can no longer be watched: a fatal error.
const PARENT_LOST: i32 = 70;

/// Starts the thread that waits for the end of the main process and then ends this one. Before the
/// lock, whose profile would not let a process be looked at.
///
/// It ends the process also if waiting fails: a worker that nobody can end must not go on. Returns
/// the number of the `kqueue` it waits for, which stays open as long as the process lives.
pub(crate) fn watch_parent() -> Result<RawFd, Error> {
    let parent = parent()?;
    let queue = watch::m2_watch(parent)
        .map_err(Error::WatchParent)?
        .ok_or(Error::ParentGone)?;
    // It may have ended before it was watched, and its number may be another process's by then. A
    // process whose parent ended gets a new one.
    if self::parent()? != parent {
        return Err(Error::ParentGone);
    }
    let number = queue.as_raw_fd();
    std::thread::Builder::new()
        .name("connect-parent".to_owned())
        .spawn(move || {
            loop {
                match raw::take_event(&queue, None) {
                    Ok(true) => raw::exit_now(PARENT_ENDED),
                    Ok(false) => {}
                    Err(error) if interrupted(&error) => {}
                    Err(_) => raw::exit_now(PARENT_LOST),
                }
            }
        })
        .map_err(Error::WatchParent)?;
    Ok(number)
}

fn interrupted(error: &io::Error) -> bool {
    error.raw_os_error() == Some(Errno::INTR.raw_os_error())
}

/// The process that started this one. An orphan belongs to `launchd`, number 1.
fn parent() -> Result<Pid, Error> {
    getppid()
        .filter(|parent| !parent.is_init())
        .ok_or(Error::ParentGone)
}
