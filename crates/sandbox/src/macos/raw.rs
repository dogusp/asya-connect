//! The calls to macOS that neither Rust's library nor `rustix` makes: everything `unsafe` of this
//! folder but taking a handed descriptor (`unix/folder.rs`).
//!
//! Three functions are not declared in the `libc` crate, two of them not even in Apple's headers.
//! They are declared here and nowhere else, as Chromium declares them (`sandbox/mac/seatbelt.cc`),
//! and looked up by name when they are called: so Asya Connect starts on a system without them and
//! can say why it opens no session.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr::{null, null_mut};
use std::time::Duration;

use rustix::event::kqueue::{Event, EventFlags, kevent};
use rustix::process::Pid;

// ---- The lock ---------------------------------------------------------------------------------

/// `sandbox_init(3)`, in `sandbox.h`, deprecated.
type SandboxInit = unsafe extern "C" fn(*const c_char, u64, *mut *mut c_char) -> c_int;
/// Not in a header. The parameters are names and values in turn and end with a null pointer.
type SandboxInitWithParameters =
    unsafe extern "C" fn(*const c_char, u64, *const *const c_char, *mut *mut c_char) -> c_int;
/// `sandbox.h`.
type SandboxFreeError = unsafe extern "C" fn(*mut c_char);
/// Not in a header. Variadic: what follows the kind of filter is the filter's value.
type SandboxCheck = unsafe extern "C" fn(libc::pid_t, *const c_char, c_int, ...) -> c_int;

const SANDBOX_INIT: &CStr = c"sandbox_init";
const SANDBOX_INIT_WITH_PARAMETERS: &CStr = c"sandbox_init_with_parameters";
const SANDBOX_FREE_ERROR: &CStr = c"sandbox_free_error";
const SANDBOX_CHECK: &CStr = c"sandbox_check";

/// `SANDBOX_FILTER_NONE` and `SANDBOX_FILTER_PATH`, as Chromium has them.
const FILTER_NONE: c_int = 0;
const FILTER_PATH: c_int = 1;

/// Why the profile was not taken.
#[derive(Debug)]
pub(crate) enum Refused {
    /// There is no such function.
    Missing(&'static str),
    /// What the system says.
    Text(String),
}

/// The address of a function of the system, or `None`.
fn find(name: &CStr) -> Option<*mut c_void> {
    // SAFETY: the name ends with a zero; RTLD_DEFAULT looks through what is already loaded.
    let found = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    (!found.is_null()).then_some(found)
}

/// The first function of the lock that this system lacks.
pub(crate) fn missing_function() -> Option<&'static str> {
    [
        SANDBOX_INIT,
        SANDBOX_INIT_WITH_PARAMETERS,
        SANDBOX_FREE_ERROR,
        SANDBOX_CHECK,
    ]
    .into_iter()
    .find(|name| find(name).is_none())
    .map(plain)
}

/// The name as text; all of them are ASCII.
fn plain(name: &'static CStr) -> &'static str {
    name.to_str().unwrap_or("a function of the sandbox")
}

/// Puts this process under `profile`, for good. Without parameters it uses the public function, so
/// that only sessions with a folder rest on the one without documentation.
pub(crate) fn sandbox_init(
    profile: &CStr,
    parameters: &[(CString, CString)],
) -> Result<(), Refused> {
    let missing = |name| move || Refused::Missing(plain(name));
    let free = find(SANDBOX_FREE_ERROR).ok_or_else(missing(SANDBOX_FREE_ERROR))?;
    let mut text: *mut c_char = null_mut();
    let result = if parameters.is_empty() {
        let init = find(SANDBOX_INIT).ok_or_else(missing(SANDBOX_INIT))?;
        // SAFETY: `init` is the address of `sandbox_init`, whose type this is. The profile ends
        // with a zero, and `text` is a place for one pointer.
        unsafe {
            let init = std::mem::transmute::<*mut c_void, SandboxInit>(init);
            init(profile.as_ptr(), 0, &mut text)
        }
    } else {
        let init =
            find(SANDBOX_INIT_WITH_PARAMETERS).ok_or_else(missing(SANDBOX_INIT_WITH_PARAMETERS))?;
        let list: Vec<*const c_char> = parameters
            .iter()
            .flat_map(|(name, value)| [name.as_ptr(), value.as_ptr()])
            .chain([null()])
            .collect();
        // SAFETY: `init` is the address of `sandbox_init_with_parameters`, whose type this is. All
        // texts end with a zero and live until the end of the call, the list ends with a null
        // pointer, and `text` is a place for one pointer.
        unsafe {
            let init = std::mem::transmute::<*mut c_void, SandboxInitWithParameters>(init);
            init(profile.as_ptr(), 0, list.as_ptr(), &mut text)
        }
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if text.is_null() {
        return Err(Refused::Text(error.to_string()));
    }
    // SAFETY: on failure the system leaves a text that ends with a zero and belongs to us until it
    // is given back with `sandbox_free_error`, whose type this is. It is copied before.
    let copy = unsafe {
        let copy = CStr::from_ptr(text).to_string_lossy().into_owned();
        let free = std::mem::transmute::<*mut c_void, SandboxFreeError>(free);
        free(text);
        copy
    };
    Err(Refused::Text(copy))
}

/// Whether the system refuses `operation` to the process `pid`; with `None`, whether the process
/// is under any profile. `path` asks for one file.
pub(crate) fn sandbox_check(
    pid: Pid,
    operation: Option<&CStr>,
    path: Option<&CStr>,
) -> io::Result<bool> {
    let check = find(SANDBOX_CHECK)
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "there is no sandbox_check"))?;
    let pid = pid.as_raw_nonzero().get();
    let operation = operation.map_or(null(), CStr::as_ptr);
    // SAFETY: `check` is the address of `sandbox_check`, whose type this is. The texts end with a
    // zero; the filter "path" takes one such text, the filter "none" nothing.
    let answer = unsafe {
        let check = std::mem::transmute::<*mut c_void, SandboxCheck>(check);
        match path {
            Some(path) => check(pid, operation, FILTER_PATH, path.as_ptr()),
            None => check(pid, operation, FILTER_NONE),
        }
    };
    match answer {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(io::Error::last_os_error()),
    }
}

// ---- Hygiene ----------------------------------------------------------------------------------

/// No debugger can attach to this process from now on. If one is attached already, the system ends
/// the process.
pub(crate) fn deny_attach() -> io::Result<()> {
    // SAFETY: this request takes no process, address or data.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, null_mut(), 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The numbers of every open descriptor of this process.
pub(crate) fn open_descriptors() -> io::Result<Vec<c_int>> {
    const ONE: usize = size_of::<libc::proc_fdinfo>();
    let pid = rustix::process::getpid().as_raw_nonzero().get();
    let mut room = 64;
    loop {
        let mut list = vec![
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            room
        ];
        let size = c_int::try_from(room * ONE)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: `list` has room for `size` bytes of what this question is answered with.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                list.as_mut_ptr().cast(),
                size,
            )
        };
        // No process has none, so nothing written is an error too.
        let count = match usize::try_from(written) {
            Ok(written) if written > 0 => written / ONE,
            _ => return Err(io::Error::last_os_error()),
        };
        // A full list may have been cut.
        if count < room {
            list.truncate(count);
            return Ok(list.into_iter().map(|one| one.proc_fd).collect());
        }
        room *= 2;
    }
}

/// How many threads this process has.
pub(crate) fn thread_count() -> io::Result<c_int> {
    const SIZE: usize = size_of::<libc::proc_taskinfo>();
    let pid = rustix::process::getpid().as_raw_nonzero().get();
    let size = c_int::try_from(SIZE).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut info = MaybeUninit::<libc::proc_taskinfo>::uninit();
    // SAFETY: `info` has room for the `size` bytes that this question is answered with.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call above filled all of it.
    Ok(unsafe { info.assume_init() }.pti_threadnum)
}

/// The signals of a crash, for each of which macOS would write a report.
pub(crate) const CRASHES: [c_int; 7] = [
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGILL,
    libc::SIGFPE,
    libc::SIGABRT,
    libc::SIGTRAP,
    libc::SIGSYS,
];

extern "C" fn crashed(signal: c_int) {
    // SAFETY: `_exit` may be called in a signal handler. It ends the process at once.
    unsafe { libc::_exit(128 + signal) }
}

/// Ends this process with the exit code 128 + n on a crash's signal n, instead of letting macOS
/// write its registers and stacks into the user's `Library/Logs`.
///
/// The handler runs on the alternate stack of the thread that crashed, since its own may be what
/// ran out. That stack is **per thread**: this function makes sure that the calling thread has one,
/// and Rust gives one to each thread it starts. A thread that C code starts has none: if such a
/// thread overflows its stack, the handler cannot run and macOS writes its report after all.
pub(crate) fn exit_on_crash() -> io::Result<()> {
    let mut stack = MaybeUninit::<libc::stack_t>::uninit();
    // SAFETY: nothing is set, `stack` is a place for the answer.
    if unsafe { libc::sigaltstack(null(), stack.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call above filled it.
    let stack = unsafe { stack.assume_init() };
    if stack.ss_flags & libc::SS_DISABLE != 0 {
        // Never given back: it is used for as long as the process lives.
        let room: &'static mut [u8] = Box::leak(vec![0; libc::SIGSTKSZ].into_boxed_slice());
        let ours = libc::stack_t {
            ss_sp: room.as_mut_ptr().cast(),
            ss_size: room.len(),
            ss_flags: 0,
        };
        // SAFETY: `ours` names memory of that size which nothing else uses and nobody frees.
        if unsafe { libc::sigaltstack(&ours, null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let handler: extern "C" fn(c_int) = crashed;
    for signal in CRASHES {
        let action = libc::sigaction {
            sa_sigaction: handler as libc::sighandler_t,
            sa_mask: 0,
            sa_flags: libc::SA_ONSTACK,
        };
        // SAFETY: a complete action, whose handler calls nothing but `_exit`; the old one is not
        // asked for.
        if unsafe { libc::sigaction(signal, &action, null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Ends the process at once, from any thread, without running anything else of it.
pub(crate) fn exit_now(code: c_int) -> ! {
    // SAFETY: ends the process.
    unsafe { libc::_exit(code) }
}

// ---- Waiting for a process --------------------------------------------------------------------

/// Adds what `event` describes to `queue`. An event that the system refuses is the call's error.
/// `event` must be about a process or the user, not a descriptor.
pub(crate) fn add_event(queue: &OwnedFd, event: Event) -> io::Result<()> {
    debug_assert!(event.flags().contains(EventFlags::ADD));
    let mut nowhere = [MaybeUninit::<Event>::uninit(); 0];
    // SAFETY: the event names no descriptor that could be closed. Without room for answers the
    // call returns at once and gives a refused change back as its own error.
    unsafe { kevent(queue, &[event], &mut nowhere, None) }?;
    Ok(())
}

/// Takes one event from `queue`; `None` waits for ever. Says whether one came.
pub(crate) fn take_event(queue: &OwnedFd, limit: Option<Duration>) -> io::Result<bool> {
    let mut room = [MaybeUninit::<Event>::uninit(); 1];
    // SAFETY: nothing is added, and `room` holds the one event that is asked for.
    let (came, _) = unsafe { kevent(queue, &[], &mut room, limit) }?;
    Ok(!came.is_empty())
}

// ---- Starting a process -----------------------------------------------------------------------

/// `POSIX_SPAWN_SETSID` of `sys/spawn.h` (XNU `bsd/sys/spawn.h`), which `libc` does not declare.
const POSIX_SPAWN_SETSID: c_int = 0x0400;

/// The functions of `posix_spawn` give their error back instead of setting `errno`.
fn given(error: c_int) -> io::Result<()> {
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error))
    }
}

struct Actions(libc::posix_spawn_file_actions_t);

impl Actions {
    fn new() -> io::Result<Self> {
        let mut actions = null_mut();
        // SAFETY: a place for the new object.
        given(unsafe { libc::posix_spawn_file_actions_init(&mut actions) })?;
        Ok(Self(actions))
    }
}

impl Drop for Actions {
    fn drop(&mut self) {
        // SAFETY: `new` initialised it.
        unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
    }
}

struct Attributes(libc::posix_spawnattr_t);

impl Attributes {
    fn new() -> io::Result<Self> {
        let mut attributes = null_mut();
        // SAFETY: a place for the new object.
        given(unsafe { libc::posix_spawnattr_init(&mut attributes) })?;
        Ok(Self(attributes))
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: `new` initialised it.
        unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
    }
}

/// Starts `program` with `arguments` (the first is its own name), an empty environment, `/` as its
/// folder, a session of its own, no signal blocked or ignored, `/dev/null` as standard input,
/// output and error, and the descriptors `handed` under the numbers beside them. Everything else
/// is closed (`POSIX_SPAWN_CLOEXEC_DEFAULT`).
///
/// No number in `handed` may also be a descriptor of a later pair: the caller moves them out of
/// the way first.
pub(crate) fn spawn(
    program: &CStr,
    arguments: &[CString],
    handed: &[(OwnedFd, c_int)],
) -> io::Result<Pid> {
    let argv: Vec<*mut c_char> = arguments
        .iter()
        .map(|argument| argument.as_ptr().cast_mut())
        .chain([null_mut()])
        .collect();
    let environment: [*mut c_char; 1] = [null_mut()];
    let mut actions = Actions::new()?;
    let mut attributes = Attributes::new()?;
    let flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT
        | libc::POSIX_SPAWN_SETSIGDEF
        | libc::POSIX_SPAWN_SETSIGMASK
        | POSIX_SPAWN_SETSID;
    let flags =
        libc::c_short::try_from(flags).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut pid = 0;
    // SAFETY: both objects are initialised, every text ends with a zero, both lists end with a
    // null pointer, and all of it lives until the end of this block. The signal sets are plain
    // numbers that the two calls fill.
    unsafe {
        for (number, mode) in [
            (0, libc::O_RDONLY),
            (1, libc::O_WRONLY),
            (2, libc::O_WRONLY),
        ] {
            given(libc::posix_spawn_file_actions_addopen(
                &mut actions.0,
                number,
                c"/dev/null".as_ptr(),
                mode,
                0,
            ))?;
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
        let mut every: libc::sigset_t = 0;
        let mut none: libc::sigset_t = 0;
        libc::sigfillset(&mut every);
        libc::sigemptyset(&mut none);
        given(libc::posix_spawnattr_setsigdefault(
            &mut attributes.0,
            &every,
        ))?;
        given(libc::posix_spawnattr_setsigmask(&mut attributes.0, &none))?;
        given(libc::posix_spawnattr_setflags(&mut attributes.0, flags))?;
        given(libc::posix_spawn(
            &mut pid,
            program.as_ptr(),
            &actions.0,
            &attributes.0,
            argv.as_ptr(),
            environment.as_ptr(),
        ))?;
    }
    Pid::from_raw(pid).ok_or_else(|| io::Error::other("posix_spawn gave no process number"))
}
