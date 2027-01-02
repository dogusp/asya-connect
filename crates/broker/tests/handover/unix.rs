//! Linux and macOS: the worker finds its channel on descriptor 3.

use std::fs::File;
use std::io;
use std::mem::ManuallyDrop;
use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

use asya_connect_ipc::{ChannelStart, ChildEnd, Error, PeerProcess};
use rustix::io::FdFlags;

use crate::common::TestResult;

const CHANNEL_DESCRIPTOR: RawFd = 3;

/// The descriptors above the channel's that are open. The one the list is read through is closed
/// again by then, and so left out.
fn open_above_the_channel() -> io::Result<Vec<RawFd>> {
    let numbers: Vec<RawFd> = std::fs::read_dir("/dev/fd")?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|number| *number > CHANNEL_DESCRIPTOR)
        .collect();
    Ok(numbers
        .into_iter()
        .filter(|number| {
            // SAFETY: only asks whether the number (never -1) is open; one that is not gives an
            // error.
            let asked = unsafe { BorrowedFd::borrow_raw(*number) };
            rustix::io::fcntl_getfd(asked).is_ok()
        })
        .collect())
}

/// Gets this process ready to start workers.
///
/// Whatever it inherited from whoever started it (a CI runner can leave a pipe open, as GitHub's
/// did with fd 142) becomes close-on-exec, so the worker's check measures what this test and the
/// broker hand on, not the runner's leaks. And descriptor 3 is in use from here to the end, or the
/// pipe the standard library starts a process with could get that number, and the child would put
/// the channel over it.
pub(crate) fn prepare() -> io::Result<File> {
    for number in open_above_the_channel()? {
        // SAFETY: a descriptor open in this process, of which only the flags are changed.
        let open = unsafe { BorrowedFd::borrow_raw(number) };
        rustix::io::fcntl_setfd(open, FdFlags::CLOEXEC)?;
    }
    File::open("/dev/null")
}

pub(crate) fn spawn(mut command: Command, channel: ChildEnd) -> io::Result<Child> {
    let channel = rustix::io::fcntl_dupfd_cloexec(channel.raw_handle(), CHANNEL_DESCRIPTOR + 1)?;
    let put_in_place = move || {
        // SAFETY: after the fork, in the child, this number is either free or a copy of something
        // of the parent's that the child does not use. It is only the target of `dup2`, and never
        // dropped.
        let mut place = ManuallyDrop::new(unsafe { OwnedFd::from_raw_fd(CHANNEL_DESCRIPTOR) });
        // The copy is made without close-on-exec.
        rustix::io::dup2(&channel, &mut place).map_err(io::Error::from)
    };
    // SAFETY: the closure makes one system call and allocates nothing.
    unsafe { command.pre_exec(put_in_place) };
    command.spawn()
}

pub(crate) fn peer(_child: &Child) -> Result<PeerProcess, Error> {
    Ok(PeerProcess::default())
}

pub(crate) fn channel_start(_args: &[String]) -> Result<ChannelStart, &'static str> {
    Ok(ChannelStart::Fixed)
}

/// Nothing but standard input, output, error and the channel may be open in a worker that was just
/// started.
pub(crate) fn check_nothing_else_was_inherited() -> TestResult {
    let inherited = open_above_the_channel()?;
    if inherited.is_empty() {
        Ok(())
    } else {
        Err(format!("inherited descriptors {inherited:?}").into())
    }
}
