//! Linux and macOS: signals, descriptors and children.

use std::io::{self, PipeWriter};

use rustix::io::{Errno, FdFlags, fcntl_setfd};
use rustix::process::{Resource, Rlimit, WaitId, WaitIdOptions, getrlimit, setrlimit, waitid};

/// From now on `SIGTERM` does nothing to this process, nor to what it starts.
pub(crate) fn do_not_end_when_asked() -> io::Result<()> {
    // SAFETY: no handler of ours: the signal is only ignored.
    if unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) } == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A descriptor that the next program would get.
pub(crate) fn let_it_be_inherited(end: &PipeWriter) -> io::Result<()> {
    Ok(fcntl_setfd(end, FdFlags::empty())?)
}

/// How many files this process may have open.
pub(crate) fn open_files() -> String {
    format!("{:?}", getrlimit(Resource::Nofile).current)
}

/// Gives this process a low limit, as if it had been started with it, and raises it as the application
/// does. What [`open_files`] said in between.
pub(crate) fn lower_and_raise_open_files() -> io::Result<String> {
    let maximum = getrlimit(Resource::Nofile).maximum;
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(200),
            maximum,
        },
    )?;
    let before = open_files();
    asya_connect_broker::raise_open_files(10_240)?;
    if open_files() == before {
        return Err(io::Error::other("the limit was not raised"));
    }
    Ok(before)
}

/// This process has no child: none that runs, and none that ended and was not collected.
pub(crate) fn no_child_is_left() -> bool {
    // Only looks: collecting is the broker's part.
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    matches!(waitid(WaitId::All, options), Err(Errno::CHILD))
}
