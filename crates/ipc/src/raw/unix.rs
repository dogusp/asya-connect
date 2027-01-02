//! Linux and macOS: descriptors, mappings and waiting.

use std::ffi::c_void;
use std::io;
use std::mem::ManuallyDrop;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::FileType;
use rustix::io::{Errno, FdFlags};
use rustix::mm::{MapFlags, ProtFlags};
use rustix::net::sockopt;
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

/// Whether `handle` is a regular file.
pub(crate) fn is_file(handle: BorrowedFd<'_>) -> io::Result<bool> {
    let stat = rustix::fs::fstat(handle)?;
    Ok(FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile)
}

/// The stack of a [`Closer`]'s thread, which makes three system calls.
const CLOSING_STACK_BYTES: usize = 64 * 1024;

/// What a [`Closer`]'s thread does, for whoever starts it.
type Work = Box<dyn FnOnce() + Send>;

/// The one thread that closes what one worker could make a `close` wait for. It is there before the
/// worker gets anything, so there is never a moment in which the caller would have to close itself.
///
/// Each channel and each [`crate::UntakenStreams`] has its own, not the process one for all: the
/// close that one worker holds up then holds up only what that same worker was given. Whoever gives
/// a worker more looks at [`waiting`](Self::waiting) first, and gives nothing above a limit. The
/// thread ends after the last clone is gone and everything was closed. Once the worker has ended,
/// nobody can change a socket any more that the thread put back, so only the close that it is in
/// then can still wait (327 s at most on macOS).
#[derive(Debug, Clone)]
pub(crate) struct Closer {
    sockets: mpsc::Sender<OwnedFd>,
    waiting: Arc<AtomicUsize>,
}

impl Closer {
    /// Starts the thread.
    pub(crate) fn start() -> io::Result<Self> {
        Self::start_on(|work| {
            std::thread::Builder::new()
                .name("connect-close".to_owned())
                .stack_size(CLOSING_STACK_BYTES)
                .spawn(work)
                .map(drop)
        })
    }

    /// Has `spawn` start the thread.
    pub(crate) fn start_on(spawn: impl FnOnce(Work) -> io::Result<()>) -> io::Result<Self> {
        let (sockets, queue) = mpsc::channel::<OwnedFd>();
        let waiting = Arc::new(AtomicUsize::new(0));
        let left = Arc::clone(&waiting);
        spawn(Box::new(move || {
            for socket in queue {
                // Right before the close, to leave the worker as little time as there can be. Either
                // may fail (a connection that was reset has no options any more on macOS, and not
                // everything here is a socket): this thread is there for that.
                let _ = sockopt::set_socket_linger(&socket, None);
                let _ = rustix::io::ioctl_fionbio(&socket, true);
                drop(socket);
                left.fetch_sub(1, Ordering::Release);
            }
        }))?;
        Ok(Self { sockets, waiting })
    }

    /// How many are not closed yet.
    pub(crate) fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    fn close(&self, socket: OwnedFd) {
        self.waiting.fetch_add(1, Ordering::AcqRel);
        if let Err(mpsc::SendError(socket)) = self.sockets.send(socket) {
            // Cannot be: the thread ends only after the last `Closer`, and nothing in it panics. A
            // number that stays taken would be better than a caller that waits.
            std::mem::forget(socket);
        }
    }
}

/// A socket of the main process that a worker has too, or into which a worker can put sockets of
/// its own. Dropping it never waits for that worker, and never closes it on the caller's thread.
///
/// A socket's options and its mode belong to the socket, not to one descriptor of it. So whoever
/// has the other descriptor can set `SO_LINGER`, leave data that the server never takes, and make
/// the **last** close wait for it: XNU up to 327 s (`soclose_locked`, unless the socket is
/// non-blocking, which the worker can change as well), Linux for as long as was set, whatever the
/// mode (`inet_release`). The last close of a Unix socket closes what waits in it, with the same
/// result (`sorflush`, `unp_dispose`). The [`Closer`] puts both settings back and closes; a worker
/// that sets them again in that very moment holds up that thread and nobody else.
///
/// The worker's lock allows no `SO_LINGER` in the first place, on Linux and macOS.
#[derive(Debug)]
pub(crate) struct ClosedElsewhere {
    socket: ManuallyDrop<OwnedFd>,
    closer: Closer,
}

impl ClosedElsewhere {
    pub(crate) fn new(socket: OwnedFd, closer: &Closer) -> Self {
        Self {
            socket: ManuallyDrop::new(socket),
            closer: closer.clone(),
        }
    }

    /// Who will close it.
    #[cfg(target_os = "macos")]
    pub(crate) fn closer(&self) -> &Closer {
        &self.closer
    }
}

impl AsFd for ClosedElsewhere {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl AsRawFd for ClosedElsewhere {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

impl Drop for ClosedElsewhere {
    fn drop(&mut self) {
        // SAFETY: taken here and nowhere else, and `self.socket` is not used after it.
        let socket = unsafe { ManuallyDrop::take(&mut self.socket) };
        self.closer.close(socket);
    }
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
pub(crate) fn register<S: AsFd + AsRawFd>(socket: S) -> Result<AsyncFd<S>, Error> {
    if tokio::runtime::Handle::try_current().is_err() {
        return Err(Error::NoRuntime);
    }
    // SAFETY: what is given here (an `OwnedFd`, or a type of ours around one) owns an open
    // descriptor that stays open, and the same file, until it is dropped or taken out; its
    // `as_raw_fd` always gives that one descriptor.
    unsafe { AsyncFd::register(socket) }.map_err(|error| Error::Io(error.into_parts().1))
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
