//! Linux and macOS: descriptors, mappings and waiting.

use std::ffi::c_void;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::{Errno, FdFlags};
use rustix::mm::{MapFlags, ProtFlags};
use tokio::io::unix::AsyncFd;

use crate::channel::ChannelStart;
use crate::error::{Error, HandleRejection};
use crate::mapping::Access;

/// Where a worker finds its channel: the first descriptor after standard input, output and error
/// (the sandbox crate's `CHANNEL_NUMBER`).
const CHANNEL_DESCRIPTOR: RawFd = 3;

/// The descriptor, borrowed: one name for both system families.
pub(crate) fn borrow(handle: &OwnedFd) -> BorrowedFd<'_> {
    handle.as_fd()
}

/// Maps the first `len` bytes of `memory`, shared, at an address the kernel chooses.
pub(crate) fn map(memory: BorrowedFd<'_>, len: usize, access: Access) -> io::Result<NonNull<u8>> {
    let protection = match access {
        Access::Read => ProtFlags::READ,
        Access::Write => ProtFlags::READ | ProtFlags::WRITE,
    };
    // SAFETY: a null hint lets the kernel choose a fresh range, so no memory in use is replaced.
    // The callers map memory whose size cannot change, and no more than its size.
    let start = unsafe {
        rustix::mm::mmap(
            std::ptr::null_mut(),
            len,
            protection,
            MapFlags::SHARED,
            memory,
            0,
        )
    }?;
    // A null for a null hint would be a kernel bug, refused rather than trusted.
    NonNull::new(start.cast()).ok_or_else(|| Errno::FAULT.into())
}

/// Undoes [`map`].
///
/// # Safety
///
/// `start` and `len` are what one [`map`] returned and was given, not unmapped before, and
/// nothing refers to the bytes any more.
pub(crate) unsafe fn unmap(start: NonNull<u8>, len: usize) {
    // An error would mean that the range was not mapped; a destructor can do nothing about it.
    // SAFETY: the caller's promise.
    let _ = unsafe { rustix::mm::munmap(start.as_ptr().cast::<c_void>(), len) };
}

/// Keeps mapped pages out of the swap (`mlock`) until they are unmapped.
pub(crate) fn keep_in_memory(start: NonNull<u8>, len: usize) -> io::Result<()> {
    // SAFETY: locking changes no byte; a range that is not mapped gives an error.
    Ok(unsafe { rustix::mm::mlock(start.as_ptr().cast::<c_void>(), len) }?)
}

/// Takes the descriptor a worker was started with. Only [`crate::Channel::take`] calls this, once
/// per process.
pub(crate) fn inherited(start: ChannelStart) -> Result<OwnedFd, Error> {
    let number = match start {
        ChannelStart::Fixed => CHANNEL_DESCRIPTOR,
        ChannelStart::Named(number) => RawFd::try_from(number)
            .ok()
            .filter(|number| *number >= CHANNEL_DESCRIPTOR)
            .ok_or(HandleRejection::NotAChannel)?,
    };
    // SAFETY: only asks whether the number is an open descriptor (it is 3 or more, so never the
    // -1 a `BorrowedFd` may not be), and borrows it for this one call.
    let flags = rustix::io::fcntl_getfd(unsafe { BorrowedFd::borrow_raw(number) });
    if flags.is_err() {
        return Err(HandleRejection::NotAChannel.into());
    }
    // SAFETY: the process that started this one put its channel there for it, nothing else here
    // knows the number, and `Channel::take` asks for it only once: this is its one owner.
    let channel = unsafe { OwnedFd::from_raw_fd(number) };
    rustix::io::fcntl_setfd(&channel, FdFlags::CLOEXEC).map_err(io::Error::from)?;
    Ok(channel)
}

/// Gives a descriptor to the runtime of this thread.
///
/// # Errors
///
/// [`Error::NoRuntime`] outside a runtime.
pub(crate) fn register(fd: OwnedFd) -> Result<AsyncFd<OwnedFd>, Error> {
    if tokio::runtime::Handle::try_current().is_err() {
        return Err(Error::NoRuntime);
    }
    // SAFETY: an `OwnedFd` is an open descriptor that stays open, and the same file, until it is
    // dropped or taken out; its `as_raw_fd` always gives that one descriptor.
    unsafe { AsyncFd::register(fd) }.map_err(|error| Error::Io(error.into_parts().1))
}

/// Waits until `fd` is ready for `what` (or its other end is gone); `false` when `by` passed.
pub(crate) fn wait(fd: BorrowedFd<'_>, what: PollFlags, by: Option<Instant>) -> io::Result<bool> {
    loop {
        let limit = by.map(|by| {
            let left = by.saturating_duration_since(Instant::now());
            Timespec {
                tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: left.subsec_nanos().into(),
            }
        });
        let mut fds = [PollFd::new(&fd, what)];
        match rustix::event::poll(&mut fds, limit.as_ref()) {
            Ok(0) if by.is_some_and(|by| by <= Instant::now()) => return Ok(false),
            // A wait that ended a moment early.
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => return Ok(true),
            Err(errno) => return Err(errno.into()),
        }
    }
}
