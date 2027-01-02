//! Linux and macOS.

/// Ends the process now with `status`: no destructors, no atexit handlers, nothing that could
/// wait on the Qt thread, which may be the part that hangs.
pub(crate) fn exit_at_once(status: i32) -> ! {
    // SAFETY: `_exit` takes no pointers and never returns; it is async-signal-safe and does
    // not touch any state of this process that another thread could be using.
    unsafe { libc::_exit(status) }
}
