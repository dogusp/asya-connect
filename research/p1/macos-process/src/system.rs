//! The calls of PORT.md section 5 that Rust's own library does not make: start, lock, watch, count.

use std::ffi::{CStr, CString, c_char, c_int};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::ptr::null_mut;
use std::time::Duration;

use rustix::event::kqueue::{
    Event, EventFilter, EventFlags, ProcessEvents, UserDefinedFlags, UserFlags, kevent, kqueue,
};
use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_setfd};
use rustix::process::{Pid, Resource, Rlimit, getrlimit, setrlimit};

// In libSystem, which every program is linked to.
unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    // The `libc` crate does not declare it.
    fn posix_spawn_file_actions_addinherit_np(
        actions: *mut libc::posix_spawn_file_actions_t,
        fd: c_int,
    ) -> c_int;
}

/// `sys/spawn.h`; the `libc` crate does not declare it.
const POSIX_SPAWN_SETSID: c_int = 0x0400;

/// The lock without a folder, to the letter of the product (`crates/sandbox/src/macos/profile.rs`).
const PROFILE: &CStr = c"(version 1)
(deny default)
(allow sysctl-read (sysctl-name \"hw.ncpu\" \"hw.pagesize\"))
(when (defined? 'socket-option-set) (deny socket-option-set))
";

/// The number of the worker's channel.
pub const CHANNEL: c_int = 3;

/// Takes the lock.
pub fn lock() -> Result<(), String> {
    let mut error: *mut c_char = null_mut();
    // SAFETY: the profile ends with a zero, `error` is a place for one pointer.
    if unsafe { sandbox_init(PROFILE.as_ptr(), 0, &mut error) } == 0 {
        return Ok(());
    }
    if error.is_null() {
        return Err(io::Error::last_os_error().to_string());
    }
    // SAFETY: on failure the system leaves a text that ends with a zero. It is not freed: the
    // process ends right after.
    Err(unsafe { CStr::from_ptr(error) }
        .to_string_lossy()
        .into_owned())
}

/// What a session may take after the lock (`crates/sandbox/src/memory.rs`).
const ROOM: u64 = 4096 << 20;
/// How closely the size of the address space is found, and more than any address space.
const STEP: u64 = 1 << 20;
const TOP: u64 = 1 << 62;

/// The limit on memory as the product finds it (`hygiene.rs`): the smallest limit that the kernel takes is the
/// size of the address space. Gives that size in MiB.
pub fn limit_memory() -> io::Result<u64> {
    let hard = getrlimit(Resource::As).maximum;
    let top = hard.unwrap_or(TOP).min(TOP);
    let set = |current, maximum| {
        setrlimit(
            Resource::As,
            Rlimit {
                current: Some(current),
                maximum,
            },
        )
    };
    set(top, hard)?;
    let (mut refused, mut found) = (0, top);
    while found - refused > STEP {
        let middle = refused + (found - refused) / 2;
        if set(middle, hard).is_ok() {
            found = middle;
        } else {
            refused = middle;
        }
    }
    let most = found.saturating_add(ROOM).min(top);
    set(most, Some(most))?;
    Ok(found >> 20)
}

/// A copy of `fd` with a number that is out of the way of those a worker gets.
pub fn out_of_the_way(fd: OwnedFd) -> io::Result<OwnedFd> {
    Ok(fcntl_dupfd_cloexec(&fd, 20)?)
}

/// The functions of `posix_spawn` give their error back instead of setting `errno`.
fn given(error: c_int) -> io::Result<()> {
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error))
    }
}

struct Actions(libc::posix_spawn_file_actions_t);
impl Drop for Actions {
    fn drop(&mut self) {
        // SAFETY: it was initialised when it was made.
        unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
    }
}

struct Attributes(libc::posix_spawnattr_t);
impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: it was initialised when it was made.
        unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
    }
}

/// How a worker is started.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// As the product does (`crates/sandbox/src/macos/raw.rs`).
    Product,
    /// The same, but it may print where this program prints.
    Talking,
    /// Without `POSIX_SPAWN_CLOEXEC_DEFAULT`, to show what that does.
    Forgetful,
}

/// Starts this program again. `handed`: descriptors and the numbers they get.
pub fn start(arguments: &[&str], handed: &[(BorrowedFd<'_>, c_int)], way: Way) -> io::Result<Pid> {
    let program = CString::new(std::env::current_exe()?.as_os_str().as_bytes())?;
    let arguments = arguments
        .iter()
        .map(|one| CString::new(*one))
        .collect::<Result<Vec<_>, _>>()?;
    let mut argv = vec![program.as_ptr().cast_mut()];
    argv.extend(arguments.iter().map(|one| one.as_ptr().cast_mut()));
    argv.push(null_mut());
    let environment: [*mut c_char; 1] = [null_mut()];

    let mut flags = libc::POSIX_SPAWN_SETSIGDEF | libc::POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSID;
    if way != Way::Forgetful {
        flags |= libc::POSIX_SPAWN_CLOEXEC_DEFAULT;
    }
    let mut pid = 0;
    // SAFETY: every pointer is to something that lives until the end of this block, and both
    // objects are initialised before they are used.
    unsafe {
        let mut actions = Actions(null_mut());
        given(libc::posix_spawn_file_actions_init(&mut actions.0))?;
        given(libc::posix_spawn_file_actions_addopen(
            &mut actions.0,
            0,
            c"/dev/null".as_ptr(),
            libc::O_RDONLY,
            0,
        ))?;
        for number in [1, 2] {
            given(if way == Way::Product {
                libc::posix_spawn_file_actions_addopen(
                    &mut actions.0,
                    number,
                    c"/dev/null".as_ptr(),
                    libc::O_WRONLY,
                    0,
                )
            } else {
                posix_spawn_file_actions_addinherit_np(&mut actions.0, number)
            })?;
        }
        for (fd, number) in handed {
            given(libc::posix_spawn_file_actions_adddup2(
                &mut actions.0,
                fd.as_raw_fd(),
                *number,
            ))?;
        }
        given(libc::posix_spawn_file_actions_addchdir_np(
            &mut actions.0,
            c"/".as_ptr(),
        ))?;
        let mut attributes = Attributes(null_mut());
        given(libc::posix_spawnattr_init(&mut attributes.0))?;
        let mut every: libc::sigset_t = 0;
        let mut none: libc::sigset_t = 0;
        libc::sigfillset(&mut every);
        libc::sigemptyset(&mut none);
        given(libc::posix_spawnattr_setsigdefault(
            &mut attributes.0,
            &every,
        ))?;
        given(libc::posix_spawnattr_setsigmask(&mut attributes.0, &none))?;
        given(libc::posix_spawnattr_setflags(
            &mut attributes.0,
            flags as libc::c_short,
        ))?;
        given(libc::posix_spawn(
            &mut pid,
            program.as_ptr(),
            &actions.0,
            &attributes.0,
            argv.as_ptr(),
            environment.as_ptr(),
        ))?;
    }
    Pid::from_raw(pid).ok_or_else(|| io::Error::other("posix_spawn gave no number"))
}

/// A `kqueue` that becomes readable when `pid` ends. `ESRCH`: it is ending or has ended.
pub fn watch(pid: Pid) -> io::Result<OwnedFd> {
    let queue = kqueue()?;
    fcntl_setfd(&queue, FdFlags::CLOEXEC)?;
    let filter = EventFilter::Proc {
        pid,
        flags: ProcessEvents::EXIT,
    };
    let change = Event::new(filter, EventFlags::ADD, null_mut());
    let mut nowhere = [MaybeUninit::<Event>::uninit(); 0];
    // SAFETY: the change names a process, not a descriptor. Without room for events the call
    // returns at once and gives a refused change back as its own error.
    unsafe { kevent(&queue, &[change], &mut nowhere, None) }?;
    Ok(queue)
}

/// A `kqueue` that is ready at once, for a worker that had ended before it could be watched
/// (`m2_ended_already` of the product).
pub fn ended_already() -> io::Result<OwnedFd> {
    let queue = kqueue()?;
    fcntl_setfd(&queue, FdFlags::CLOEXEC)?;
    let now = EventFilter::User {
        ident: 0,
        flags: UserFlags::TRIGGER,
        user_flags: UserDefinedFlags::new(0),
    };
    let change = Event::new(now, EventFlags::ADD, null_mut());
    let mut nowhere = [MaybeUninit::<Event>::uninit(); 0];
    // SAFETY: the change names no descriptor, and there is no room for events.
    unsafe { kevent(&queue, &[change], &mut nowhere, None) }?;
    Ok(queue)
}

/// Takes an event from the queue; `limit` `None` waits for ever. Says whether one came.
pub fn take_event(queue: BorrowedFd<'_>, limit: Option<Duration>) -> io::Result<bool> {
    let mut room = [MaybeUninit::<Event>::uninit(); 1];
    // SAFETY: nothing is changed, and `room` holds the one event that is asked for.
    let (came, _) = unsafe { kevent(queue, &[], &mut room, limit) }?;
    Ok(!came.is_empty())
}

/// The numbers of the open descriptors up to `limit`, counted in the way that works inside the lock.
pub fn open_numbers(limit: c_int) -> Vec<c_int> {
    (0..limit)
        // SAFETY: F_GETFD takes any number and changes nothing.
        .filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
        .collect()
}

/// The numbers of every open descriptor, asked as the product does before the lock.
pub fn listed() -> io::Result<Vec<c_int>> {
    let mut list = [libc::proc_fdinfo {
        proc_fd: 0,
        proc_fdtype: 0,
    }; 1024];
    // SAFETY: `list` has the size that is named.
    let written = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDLISTFDS,
            0,
            list.as_mut_ptr().cast(),
            size_of_val(&list) as c_int,
        )
    };
    match usize::try_from(written) {
        Ok(written) if written > 0 => Ok(list
            .iter()
            .take(written / size_of::<libc::proc_fdinfo>())
            .map(|one| one.proc_fd)
            .collect()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The memory this process answers for, in KiB, as the Activity Monitor counts it.
pub fn footprint() -> u64 {
    let mut usage = MaybeUninit::<libc::rusage_info_v4>::zeroed();
    // SAFETY: the structure belongs to the version that is asked for, and is zeroes until filled.
    unsafe {
        let pid = libc::getpid();
        let place = usage.as_mut_ptr().cast::<libc::rusage_info_t>();
        libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, place);
        usage.assume_init().ri_phys_footprint / 1024
    }
}
