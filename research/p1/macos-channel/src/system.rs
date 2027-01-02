//! Counting and the raw calls of an attacker, which no safe library makes.

use std::ffi::{c_int, c_void};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// The numbers of all open descriptors of this process.
pub fn open_numbers() -> Vec<RawFd> {
    let mut list = vec![
        libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0
        };
        8192
    ];
    let size = list.len() * size_of::<libc::proc_fdinfo>();
    // SAFETY: the list has the size that is named.
    let filled = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDLISTFDS,
            0,
            list.as_mut_ptr().cast::<c_void>(),
            size as c_int,
        )
    };
    let count = usize::try_from(filled).unwrap_or(0) / size_of::<libc::proc_fdinfo>();
    list.truncate(count);
    let mut numbers: Vec<RawFd> = list.iter().map(|one| one.proc_fd).collect();
    numbers.sort_unstable();
    numbers
}

/// Closes what is open now and was not in `before`; says how many there were.
pub fn close_new(before: &[RawFd]) -> usize {
    let new: Vec<RawFd> = open_numbers()
        .into_iter()
        .filter(|number| !before.contains(number))
        .collect();
    for number in &new {
        // SAFETY: nobody in this program knows about them: that is what makes them lost.
        unsafe { libc::close(*number) };
    }
    new.len()
}

/// How many descriptors are on their way in the whole system.
pub fn in_flight() -> io::Result<c_int> {
    let mut number: c_int = 0;
    let mut size = size_of::<c_int>();
    // SAFETY: the place has the size that is named; nothing is set.
    let result = unsafe {
        libc::sysctlbyname(
            c"net.local.inflight".as_ptr(),
            (&raw mut number).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result == 0 {
        Ok(number)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The soft limit of open descriptors; gives the old one back.
pub fn limit_descriptors(number: u64) -> io::Result<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls use one structure.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return Err(io::Error::last_os_error());
        }
        let before = limit.rlim_cur;
        limit.rlim_cur = number.min(limit.rlim_max);
        if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(before)
    }
}

/// `struct cmsghdr` is three numbers of 32 bits, so a list of such numbers is aligned for it.
const HEAD: usize = 3;

/// Sends `bytes` with as many copies of `handle` as are asked for, in one message.
pub fn send_many(
    socket: BorrowedFd<'_>,
    bytes: &[u8],
    handle: RawFd,
    count: usize,
) -> io::Result<usize> {
    let length = (HEAD + count) * 4;
    let mut control = vec![handle as u32; HEAD + count];
    control[0] = length as u32;
    control[1] = libc::SOL_SOCKET as u32;
    control[2] = libc::SCM_RIGHTS as u32;
    let mut data = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: the message points at the lists above, with their true lengths.
    let sent = unsafe {
        let mut message: libc::msghdr = MaybeUninit::zeroed().assume_init();
        message.msg_iov = &mut data;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = length as libc::socklen_t;
        libc::sendmsg(socket.as_raw_fd(), &message, 0)
    };
    usize::try_from(sent).map_err(|_| io::Error::last_os_error())
}

/// What a look sees.
#[derive(Debug, PartialEq, Eq)]
pub struct Seen {
    pub bytes: usize,
    pub cut: bool,
    /// How much of the room for control messages the kernel says it used.
    pub control: usize,
}

/// The look itself (`MSG_PEEK`), with 8 bytes of room for control messages: what `descriptors_wait` rests on.
pub fn look(socket: BorrowedFd<'_>) -> io::Result<Seen> {
    let mut control = [0_u64; 1];
    let mut byte = 0_u8;
    let mut data = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    // SAFETY: the message points at the places above, with their true lengths.
    let (got, message) = unsafe {
        let mut message: libc::msghdr = MaybeUninit::zeroed().assume_init();
        message.msg_iov = &mut data;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = 8;
        let got = libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_PEEK);
        (got, message)
    };
    Ok(Seen {
        bytes: usize::try_from(got).map_err(|_| io::Error::last_os_error())?,
        cut: message.msg_flags & libc::MSG_CTRUNC != 0,
        control: message.msg_controllen as usize,
    })
}

/// What a careless receiver gets.
pub struct Careless {
    pub bytes: usize,
    pub handles: Vec<OwnedFd>,
    pub cut: bool,
}

/// Receives with room for `room` descriptors; with none, as a plain `recv` does.
pub fn receive_carelessly(
    socket: BorrowedFd<'_>,
    bytes: &mut [u8],
    room: usize,
) -> io::Result<Careless> {
    let mut control = vec![0_u32; HEAD + room];
    let mut data = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: the message points at the lists above, with their true lengths.
    let (got, length, flags) = unsafe {
        let mut message: libc::msghdr = MaybeUninit::zeroed().assume_init();
        message.msg_iov = &mut data;
        message.msg_iovlen = 1;
        if room > 0 {
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = (control.len() * 4) as libc::socklen_t;
        }
        let got = libc::recvmsg(socket.as_raw_fd(), &mut message, 0);
        (got, message.msg_controllen as usize, message.msg_flags)
    };
    let bytes = usize::try_from(got).map_err(|_| io::Error::last_os_error())?;
    let named = if room == 0 {
        0
    } else {
        (length / 4).saturating_sub(HEAD)
    };
    let handles = control[HEAD..HEAD + named.min(room)]
        .iter()
        // SAFETY: the kernel has just opened these for us.
        .map(|number| unsafe { OwnedFd::from_raw_fd(*number as RawFd) })
        .collect();
    Ok(Careless {
        bytes,
        handles,
        cut: flags & libc::MSG_CTRUNC != 0,
    })
}
