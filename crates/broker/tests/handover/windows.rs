//! Windows: the worker inherits its end of the channel and finds its number on the command line.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::process::{Child, Command};

use asya_connect_ipc::{ChannelStart, ChildEnd, Error, PeerProcess, SandboxReport};
use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

use crate::common::TestResult;

/// An honest report: this worker does not confine itself.
pub(crate) const REPORT: SandboxReport = SandboxReport::Windows {
    container: false,
    capabilities: 0,
    restricted: false,
    job: false,
    mitigations: 0,
    tried: 0,
};

/// Nothing to prepare: handles have no fixed places.
pub(crate) fn prepare() -> io::Result<()> {
    Ok(())
}

pub(crate) fn spawn(mut command: Command, channel: ChildEnd) -> io::Result<Child> {
    let handle = channel.raw_handle().as_raw_handle();
    // SAFETY: an open handle of this process.
    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // An inherited handle has the same number in the child. Nothing else is started meanwhile.
    command.arg(format!("--channel={}", handle.addr()));
    command.spawn()
}

pub(crate) fn peer(child: &Child) -> Result<PeerProcess, Error> {
    let process = child.as_handle().try_clone_to_owned()?;
    Ok(PeerProcess::from_raw(Some(process)))
}

pub(crate) fn channel_start(args: &[String]) -> Result<ChannelStart, &'static str> {
    args.iter()
        .find_map(|arg| arg.strip_prefix("--channel="))
        .and_then(|number| number.parse().ok())
        .map(ChannelStart::Named)
        .ok_or("no --channel")
}

/// Not asked here: a process cannot list its handles by a documented call.
pub(crate) fn check_nothing_else_was_inherited() -> TestResult {
    Ok(())
}

/// Names are looked up without a process.
pub(crate) fn wait_for_helpers() -> TestResult {
    Ok(())
}
