//! Linux and macOS: the channel is on its descriptor.

use std::ffi::OsString;
use std::io;

use asya_connect_ipc::ChannelStart;

/// Where the channel is. Nothing on the command line says so.
pub(crate) fn channel_start(_: &mut Vec<OsString>) -> Option<ChannelStart> {
    Some(ChannelStart::Fixed)
}

/// Ends the process at once, without running any more of its code.
pub(crate) fn exit_now(code: u8) -> ! {
    // SAFETY: `_exit` ends the process without running any of its code again; nothing relies on
    // destructors here (the kernel closes descriptors and frees memory).
    unsafe { libc::_exit(i32::from(code)) }
}

/// Nothing but what every system needs.
pub(crate) fn warm_up() -> io::Result<()> {
    Ok(())
}
