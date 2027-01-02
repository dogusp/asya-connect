//! Raw system calls for a process copied from a multithreaded one, between the copy and
//! `execve`: the new worker in [`spawn`](super::spawn) and the map writer's launch in
//! [`namespaces`](super::namespaces).
//!
//! Between the copy (`clone3`, or `clone` where that is missing: [`copy_process`]) and `execve` the new
//! process is a copy of a main process that may have many
//! threads, and any lock one of them held at the moment of the copy stays held in the copy for
//! ever. glibc's wrappers may take such locks: in glibc 2.44 `sigaction` takes the lock `abort`
//! uses (`__abort_lock_wrlock`), which `fork` and `posix_spawn` hold in the parent while they
//! clone, so a copy made while another thread was starting a program (`std::process::Command`,
//! `QProcess`, a browser) blocked for ever. So the new process calls no C library function but
//! `syscall` itself (a stub that only traps into the kernel and stores `errno` in thread-local
//! memory) and makes no call through `rustix` either, whose backend could be the C library.
//!
//! [`copy_process`], [`block_signals`] and [`set_signals`] are called by the main process, and so is the
//! last function, [`reaches`].

use std::os::fd::{AsRawFd, BorrowedFd};

use libc::{c_int, c_long, c_ulong, c_void};

/// The kernel's `struct sigaction` on x86_64 and aarch64 (both define `SA_RESTORER`).
#[repr(C)]
struct KernelSigaction {
    handler: usize,
    flags: u64,
    restorer: usize,
    mask: u64,
}

/// The kernel's signal set size, in bytes (`_NSIG / 8`).
const SIGSET_SIZE: usize = 8;

/// The last signal number (`_NSIG`).
pub(crate) const LAST_SIGNAL: i32 = 64;

/// The result of a system call: its value, or the `errno` it failed with.
fn result(value: c_long) -> Result<c_long, i32> {
    if value < 0 {
        // SAFETY: `__errno_location` returns this thread's errno slot (a thread-local
        // address, no lock); `syscall` just stored the error there.
        Err(unsafe { *libc::__errno_location() })
    } else {
        Ok(value)
    }
}

/// `CLONE_CLEAR_SIGHAND` (Linux 5.5): the new process starts with default handlers.
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;

/// How a process is copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Copying {
    /// `clone3`, whose copy starts with default handlers.
    Clone3,
    /// `clone`, whose copy has the handlers of the original until it resets them itself.
    Clone,
}

/// Copies the calling process, with one thread, and returns in both: 0 in the copy, its ID in the
/// original, where `pidfd` then holds a descriptor for it. Neither way shares memory (`CLONE_VM`), so
/// both go on from here on a stack of their own, as after `fork`.
///
/// `clone` of Linux before 5.2 ignores that it is asked for a descriptor: `pidfd` is unchanged then.
///
/// # Safety
///
/// `pidfd` points to a writable integer. Every signal is blocked ([`block_signals`]). The copy does
/// nothing but the raw calls of this module on data that was prepared before, and never returns to the
/// caller's own code.
pub(crate) unsafe fn copy_process(how: Copying, pidfd: *mut c_int) -> Result<c_long, i32> {
    match how {
        Copying::Clone3 => {
            // SAFETY: a plain struct of integers; all-zero is its documented default.
            let mut args: libc::clone_args = unsafe { std::mem::zeroed() };
            args.flags = libc::CLONE_PIDFD as u64 | CLONE_CLEAR_SIGHAND;
            args.pidfd = pidfd as u64;
            args.exit_signal = libc::SIGCHLD as u64;
            // SAFETY: `args` is valid for the size passed; the rest as the caller promised.
            result(unsafe {
                libc::syscall(
                    libc::SYS_clone3,
                    std::ptr::addr_of_mut!(args),
                    std::mem::size_of::<libc::clone_args>(),
                )
            })
        }
        Copying::Clone => {
            // The signal for the end is in the lowest byte. No stack is given: the copy's is a copy.
            let flags = (libc::CLONE_PIDFD | libc::SIGCHLD) as c_ulong;
            let none = std::ptr::null_mut::<c_void>();
            // The kernel puts the descriptor where the parent's thread ID would go, which is the third
            // argument on both architectures. Only the last two change their places (clone(2)), and
            // both are empty.
            // SAFETY: `pidfd` is writable; the rest as the caller promised.
            result(unsafe { libc::syscall(libc::SYS_clone, flags, none, pidfd, none, none) })
        }
    }
}

/// Blocks every signal on the calling thread and returns the mask it had (`rt_sigprocmask`). The
/// C library's function would leave out the two signals it keeps for itself, whose handlers must not
/// run in a copy either.
pub(crate) fn block_signals() -> Result<u64, i32> {
    let all = u64::MAX;
    let mut previous: u64 = 0;
    // SAFETY: two valid signal sets of SIGSET_SIZE bytes.
    result(unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::SIG_SETMASK,
            std::ptr::addr_of!(all),
            std::ptr::addr_of_mut!(previous),
            SIGSET_SIZE,
        )
    })?;
    Ok(previous)
}

/// Gives the calling thread this signal mask (`rt_sigprocmask`).
pub(crate) fn set_signals(mask: u64) -> Result<c_long, i32> {
    // SAFETY: a valid signal set of SIGSET_SIZE bytes and no old one asked for.
    result(unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::SIG_SETMASK,
            std::ptr::addr_of!(mask),
            std::ptr::null_mut::<c_void>(),
            SIGSET_SIZE,
        )
    })
}

/// Resets `signal` to its default disposition (`rt_sigaction`).
///
/// # Safety
///
/// Only in the new process (module documentation).
pub(crate) unsafe fn reset_signal(signal: i32) -> Result<c_long, i32> {
    let action = KernelSigaction {
        handler: libc::SIG_DFL,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    // SAFETY: a valid kernel sigaction and no old one asked for.
    result(unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            signal,
            std::ptr::addr_of!(action),
            std::ptr::null_mut::<c_void>(),
            SIGSET_SIZE,
        )
    })
}

/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn setsid() -> Result<c_long, i32> {
    // SAFETY: no arguments.
    result(unsafe { libc::syscall(libc::SYS_setsid) })
}

/// # Safety
///
/// Only in the new process, with a NUL-terminated `path`.
pub(crate) unsafe fn chdir(path: &std::ffi::CStr) -> Result<c_long, i32> {
    // SAFETY: a NUL-terminated path.
    result(unsafe { libc::syscall(libc::SYS_chdir, path.as_ptr()) })
}

/// A close-on-exec copy of `fd` numbered `lowest` or above (`fcntl(F_DUPFD_CLOEXEC)`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn park(fd: i32, lowest: i32) -> Result<i32, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_fcntl, fd, libc::F_DUPFD_CLOEXEC, lowest) })
        .map(|fd| fd as i32)
}

/// Marks every descriptor close-on-exec (`close_range`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn all_close_on_exec() -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe {
        libc::syscall(
            libc::SYS_close_range,
            0u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    })
}

/// Places `fd` as `target`, without close-on-exec (`dup3`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn place(fd: i32, target: i32) -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_dup3, fd, target, 0) })
}

/// Places `fd` as `target`, close-on-exec (`dup3`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn place_close_on_exec(fd: i32, target: i32) -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_dup3, fd, target, libc::O_CLOEXEC) })
}

/// Closes every descriptor from `first` on (`close_range`).
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn close_from(first: u32) -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_close_range, first, u32::MAX, 0u32) })
}

/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn no_new_privs() -> Result<c_long, i32> {
    // SAFETY: integers only.
    result(unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })
}

/// Executes `fd` (`execveat` with `AT_EMPTY_PATH`) if it is not -1, `path` otherwise; returns
/// only the `errno` of a failure.
///
/// # Safety
///
/// Only in the new process, with NULL-terminated `argv` and `envp` of NUL-terminated
/// strings, and `fd` open or -1.
pub(crate) unsafe fn exec(
    fd: i32,
    path: &std::ffi::CStr,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) -> i32 {
    // SAFETY: as the caller promised.
    let value = unsafe {
        if fd >= 0 {
            libc::syscall(
                libc::SYS_execveat,
                fd,
                c"".as_ptr(),
                argv,
                envp,
                libc::AT_EMPTY_PATH,
            )
        } else {
            libc::syscall(libc::SYS_execve, path.as_ptr(), argv, envp)
        }
    };
    result(value).err().unwrap_or(libc::EINVAL)
}

/// Writes `bytes` to `fd` once (`write`), ignoring the outcome.
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn write(fd: i32, bytes: &[u8]) {
    // SAFETY: a valid buffer of that length.
    let _ = unsafe { libc::syscall(libc::SYS_write, fd, bytes.as_ptr(), bytes.len()) };
}

/// Ends the process (`exit_group`), running nothing of the main process's.
///
/// # Safety
///
/// Only in the new process.
pub(crate) unsafe fn exit(code: i32) -> ! {
    loop {
        // SAFETY: integers only; the call does not return.
        unsafe { libc::syscall(libc::SYS_exit_group, code) };
    }
}

/// Whether the process of a pidfd has not been collected yet (signal 0, which `rustix` cannot
/// send: it takes real signals only).
pub(crate) fn reaches(pidfd: BorrowedFd<'_>) -> std::io::Result<bool> {
    // SAFETY: pidfd_send_signal with signal 0 only checks that the process the pidfd refers to
    // exists and may be signalled; it sends nothing. The pidfd is open for the whole call, and
    // the null `siginfo` and zero flags are what the call documents for "no information".
    let sent = result(unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    });
    match sent {
        Ok(_) => Ok(true),
        Err(libc::ESRCH) => Ok(false),
        Err(errno) => Err(std::io::Error::from_raw_os_error(errno)),
    }
}
