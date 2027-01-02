//! macOS.

use std::io;
use std::ptr::null_mut;

/// No debugger can attach to this process from here on. If one is attached already, macOS ends the
/// process here (`ptrace(2)`, `PT_DENY_ATTACH`).
pub(crate) fn deny_debuggers() -> io::Result<()> {
    // SAFETY: this request reads none of the other three arguments; `ptrace(2)` has them zero.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, null_mut(), 0) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
