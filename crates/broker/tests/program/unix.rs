//! Linux and macOS: signals, descriptors and children.

use std::io::{self, PipeWriter};

use rustix::io::{Errno, FdFlags, fcntl_setfd};
use rustix::process::{WaitId, WaitIdOptions, waitid};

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

/// This process has no child: none that runs, and none that ended and was not collected.
pub(crate) fn no_child_is_left() -> bool {
    // Only looks: collecting is the broker's part.
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    matches!(waitid(WaitId::All, options), Err(Errno::CHILD))
}
