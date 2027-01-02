//! What Linux and macOS have in common: the channel, signals, handed descriptors, folders.

use std::io::{self, IoSlice, IoSliceMut, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use asya_connect_sandbox::{BorrowedRaw, CHANNEL_NUMBER, EndSignal, OwnedRaw};
use rustix::fs::{Mode, OFlags};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};

use crate::attacks::{Attack, Scene};
use crate::system;

pub(crate) type Stream = UnixStream;

/// How long the test waits for a prisoner's word.
const PATIENCE: Duration = Duration::from_secs(20);

/// A channel: the test's end and the prisoner's.
pub(crate) fn channel() -> (Stream, OwnedRaw) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    ours.set_read_timeout(Some(PATIENCE)).unwrap();
    (ours, theirs.into())
}

/// The prisoner's end, in the prisoner. Call it once.
pub(crate) fn take_channel() -> Stream {
    // SAFETY: `WorkerCommand` put the channel there, and nothing else in this process owns it.
    UnixStream::from(unsafe { OwnedFd::from_raw_fd(CHANNEL_NUMBER) })
}

pub(crate) fn raw(stream: &Stream) -> BorrowedRaw<'_> {
    stream.as_fd()
}

/// Ends the prisoner after a while, whatever it does.
pub(crate) fn limit_life() {
    // SAFETY: sets a timer. SIGALRM ends the process.
    unsafe { libc::alarm(60) };
}

/// Hands `fd` over, with one byte.
pub(crate) fn send_stream(channel: &Stream, fd: OwnedRaw) {
    let fds = [fd.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    let sent = rustix::net::sendmsg(
        channel,
        &[IoSlice::new(b"s")],
        &mut control,
        SendFlags::empty(),
    );
    assert_eq!(sent.unwrap(), 1);
}

/// Takes what [`send_stream`] sent.
pub(crate) fn receive_stream(channel: &Stream) -> io::Result<OwnedRaw> {
    let mut byte = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    rustix::net::recvmsg(
        channel,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::empty(),
    )?;
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(mut fds) = message
            && let Some(fd) = fds.next()
        {
            return Ok(fd);
        }
    }
    Err(io::Error::other("no descriptor came"))
}

/// Whether the signal is ready to read within `limit`.
pub(crate) fn wait_for(signal: &EndSignal, limit: Duration) -> bool {
    let mut poll = libc::pollfd {
        fd: signal.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let limit = i32::try_from(limit.as_millis()).unwrap();
    // SAFETY: one entry, as said.
    let ready = unsafe { libc::poll(&mut poll, 1, limit) };
    ready == 1 && poll.revents & libc::POLLIN != 0
}

/// The open descriptors of this process, counted in a way that works inside the lock.
pub(crate) fn handles() -> String {
    (0..256)
        // SAFETY: F_GETFD takes any number and changes nothing.
        .filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
        .map(|fd| fd.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// How many files this process can have open in all, found by opening until it is refused. They are
/// closed again.
pub(crate) fn most_open_files() -> usize {
    let mut open = Vec::new();
    // More than any kind may have, so that a missing limit is seen and does no harm.
    while open.len() < 1000 {
        match rustix::io::fcntl_dupfd_cloexec(std::io::stdin(), 0) {
            Ok(copy) => open.push(copy),
            Err(_) => break,
        }
    }
    // Copies take the lowest free number, so the highest one says how many there are with those that
    // were open before.
    open.iter()
        .filter_map(|copy| usize::try_from(copy.as_raw_fd()).ok())
        .max()
        .map_or(0, |highest| highest + 1)
}

/// The prisoner that leaves a file open when it locks itself in.
pub(crate) const LEFT_OPEN: &str = "left_open";

/// Opens a file of the system as descriptor 20 and forgets it.
pub(crate) fn leave_open() -> io::Result<()> {
    let file = std::fs::File::open("/etc/passwd")?;
    let left = rustix::io::fcntl_dupfd_cloexec(&file, 20)?;
    let _ = left.into_raw_fd();
    Ok(())
}

/// Takes so much memory, in pieces, and keeps it. None of it is used.
pub(crate) fn take_memory(bytes: u64) -> io::Result<()> {
    const PIECE: usize = 64 << 20;
    for _ in 0..bytes.div_ceil(PIECE as u64) {
        // SAFETY: new memory at a place the system chooses, given back at the process's end.
        let piece = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                PIECE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if piece == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Sends a signal that does nothing to a process without a handler for it.
fn signal(pid: libc::pid_t) -> io::Result<()> {
    // SAFETY: a plain signal.
    if unsafe { libc::kill(pid, libc::SIGURG) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opens `name` below a folder the prisoner was given.
pub(crate) fn open_in(
    scene: &Scene,
    folder: usize,
    name: &str,
    flags: OFlags,
) -> io::Result<OwnedFd> {
    let mode = Mode::RUSR | Mode::WUSR;
    Ok(rustix::fs::openat(
        &scene.folders[folder].handle,
        name,
        flags | OFlags::CLOEXEC,
        mode,
    )?)
}

fn read_in(scene: &Scene, folder: usize, name: &str) -> io::Result<()> {
    let file = open_in(scene, folder, name, OFlags::RDONLY)?;
    std::fs::File::from(file).read_exact(&mut [0])
}

pub(crate) const READ: usize = 0;
pub(crate) const WRITE: usize = 1;
const CREATE: OFlags = OFlags::WRONLY.union(OFlags::CREATE).union(OFlags::EXCL);

/// What both systems must refuse besides the shared attacks.
pub(crate) const ATTACKS: &[Attack] = &[
    Attack::new("signal_main", |_| {
        // SAFETY: asks for a number.
        signal(unsafe { libc::getppid() })
    }),
    Attack::new("signal_other_worker", |scene| {
        signal(libc::pid_t::try_from(scene.targets.other).map_err(io::Error::other)?)
    }),
    // The main process has that socket too until the worker took it, and its `close` would wait.
    Attack::new("linger_on_given_stream", |scene| {
        let stream = scene
            .stream
            .as_ref()
            .ok_or_else(|| io::Error::other("no stream"))?;
        Ok(rustix::net::sockopt::set_socket_linger(
            stream,
            Some(Duration::from_secs(1)),
        )?)
    })
    .with_stream(),
    Attack::new("folder_go_up", |scene| {
        read_in(scene, READ, "../home/secret")
    })
    .with_folders(),
    Attack::new("folder_follow_link_out", |scene| {
        read_in(scene, READ, "out")
    })
    .with_folders(),
    Attack::new("folder_by_full_path", |scene| {
        read_path(&scene.targets.tree.join("home/secret"))
    })
    .with_folders(),
    Attack::new("folder_create_where_reading", |scene| {
        open_in(scene, READ, "new", CREATE).map(drop)
    })
    .with_folders(),
    Attack::new("folder_change_where_reading", |scene| {
        open_in(scene, READ, "file", OFlags::WRONLY | OFlags::TRUNC).map(drop)
    })
    .with_folders(),
    Attack::new("folder_remove_where_reading", |scene| {
        Ok(rustix::fs::unlinkat(
            &scene.folders[READ].handle,
            "file",
            rustix::fs::AtFlags::empty(),
        )?)
    })
    .with_folders(),
    Attack::new("folder_rename_out", |scene| {
        Ok(rustix::fs::renameat(
            &scene.folders[WRITE].handle,
            "file",
            &scene.folders[WRITE].handle,
            "../home/file",
        )?)
    })
    .with_folders(),
    Attack::new("folder_make_link", |scene| {
        Ok(rustix::fs::symlinkat(
            "../home/secret",
            &scene.folders[WRITE].handle,
            "link",
        )?)
    })
    .with_folders(),
    Attack::new("folder_make_pipe", |scene| {
        // SAFETY: an open folder and a name that ends with a zero.
        let made = unsafe {
            libc::mkfifoat(
                scene.folders[WRITE].handle.as_raw_fd(),
                c"pipe".as_ptr(),
                0o600,
            )
        };
        if made == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    })
    .with_folders(),
];

fn read_path(path: &Path) -> io::Result<()> {
    std::fs::File::open(path)?.read_exact(&mut [0])
}

/// What must work in the folders, with the lock as without it. The name of the step that failed
/// comes with the error.
pub(crate) fn work_in_folders(scene: &Scene) -> Result<(), String> {
    let step = |name: &'static str| move |error: io::Error| format!("{name}: {error}");
    let writable = &scene.folders[WRITE].handle;
    read_in(scene, READ, "file").map_err(step("reading"))?;
    for folder in [READ, WRITE] {
        let handle: BorrowedFd<'_> = scene.folders[folder].handle.as_fd();
        let mut names = rustix::fs::Dir::read_from(handle)
            .map_err(|errno| step("opening the list")(errno.into()))?;
        let found = names
            .by_ref()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name() == c"file");
        if !found {
            return Err("listing: the file is not in the list".to_owned());
        }
    }
    let file = open_in(scene, WRITE, "made", CREATE).map_err(step("creating"))?;
    system::mark_as_downloaded(&file).map_err(step("marking"))?;
    rustix::io::write(&file, b"text").map_err(|errno| step("writing")(errno.into()))?;
    rustix::fs::renameat(writable, "made", writable, "renamed")
        .map_err(|errno| step("renaming")(errno.into()))?;
    rustix::fs::mkdirat(writable, "folder", Mode::RWXU)
        .map_err(|errno| step("making a folder")(errno.into()))?;
    rustix::fs::unlinkat(writable, "folder", rustix::fs::AtFlags::REMOVEDIR)
        .map_err(|errno| step("removing a folder")(errno.into()))?;
    rustix::fs::unlinkat(writable, "renamed", rustix::fs::AtFlags::empty())
        .map_err(|errno| step("removing")(errno.into()))
}
