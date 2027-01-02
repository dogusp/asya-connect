//! macOS: starting a program of the user's with `posix_spawn`, which closes every descriptor that it
//! was not told to keep, whoever made it (`POSIX_SPAWN_CLOEXEC_DEFAULT`).
//!
//! It cannot set a limit, and the program gets the limit of open files that this process was started with
//! (`open_files.rs`). So the standard library makes a process first, which sets the limit and then becomes
//! the program by way of `posix_spawn` itself (`POSIX_SPAWN_SETEXEC`, posix_spawnattr_setflags(3)): that
//! is an `execve` with all that `posix_spawn` can do. Lowering the limit of this process for a moment
//! instead would make other threads fail that open something just then. What fails in the new process
//! comes back as the error of starting it.

use std::ffi::{CString, OsStr, OsString, c_char, c_int};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr::null_mut;

use rustix::process::{Pid, Resource, setrlimit};

use crate::open_files;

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

fn text(text: &OsStr) -> io::Result<CString> {
    Ok(CString::new(text.as_bytes())?)
}

/// The list of pointers that C wants, with its end mark. They lead into `texts`.
fn pointers(texts: &[CString]) -> Vec<*mut c_char> {
    texts
        .iter()
        .map(|text| text.as_ptr().cast_mut())
        .chain([null_mut()])
        .collect()
}

/// All that the new process needs to become the program, made before there is one: it was copied from a
/// process with threads, so it may take no memory and no lock.
struct Ready {
    /// The words and the variables, which `argv` and `envp` lead into.
    _texts: [Vec<CString>; 2],
    program: CString,
    argv: Vec<*mut c_char>,
    envp: Vec<*mut c_char>,
    actions: Actions,
    attributes: Attributes,
    /// The program's three ends, which `actions` name by their numbers.
    _stdio: Vec<OwnedFd>,
}

// SAFETY: the pointers lead to memory that this value alone owns (`_texts`, and what the system made for the
// two objects), nothing of it belongs to a thread, and after it was made nothing changes it.
unsafe impl Send for Ready {}
// SAFETY: as above: what is shared is only read.
unsafe impl Sync for Ready {}

impl Ready {
    /// Turns this process into the program. Comes back only with an error.
    fn become_it(&self) -> io::Error {
        let mut unused = 0;
        // SAFETY: both objects are initialised, every text ends with a zero, both lists end with a null
        // pointer, and all of it lives as long as `self`.
        let error = unsafe {
            libc::posix_spawn(
                &mut unused,
                self.program.as_ptr(),
                &self.actions.0,
                &self.attributes.0,
                self.argv.as_ptr(),
                self.envp.as_ptr(),
            )
        };
        io::Error::from_raw_os_error(error)
    }
}

/// Starts `program` with these arguments and this environment alone, in `folder`, in a process group of
/// its own, with `stdio` as standard input, output and error and no other descriptor. No signal is
/// blocked or ignored. Returns once it runs.
#[allow(
    clippy::zombie_processes,
    reason = "the caller waits for the process by its number"
)]
pub(crate) fn start(
    program: &Path,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    folder: &Path,
    stdio: [OwnedFd; 3],
) -> io::Result<Pid> {
    let program = text(program.as_os_str())?;
    let folder = text(folder.as_os_str())?;
    let mut words = vec![program.clone()];
    for argument in arguments {
        words.push(text(argument)?);
    }
    let mut variables = Vec::new();
    for (name, value) in environment {
        let mut variable = name.clone();
        variable.push("=");
        variable.push(value);
        variables.push(text(&variable)?);
    }
    let (argv, envp) = (pointers(&words), pointers(&variables));
    // Above the three numbers they get, so that placing one never closes another.
    let stdio = stdio
        .iter()
        .map(|end| rustix::io::fcntl_dupfd_cloexec(end, 3))
        .collect::<Result<Vec<OwnedFd>, _>>()?;
    let mut actions = Actions::new()?;
    let mut attributes = Attributes::new()?;
    let flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT
        | libc::POSIX_SPAWN_SETSIGDEF
        | libc::POSIX_SPAWN_SETSIGMASK
        | libc::POSIX_SPAWN_SETPGROUP
        | libc::POSIX_SPAWN_SETEXEC;
    let flags =
        libc::c_short::try_from(flags).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: both objects are initialised, and `folder` ends with a zero; the call copies it. The signal
    // sets are plain numbers that the two calls fill. Group 0 stands for one with the new process's own
    // number.
    unsafe {
        for (end, number) in stdio.iter().zip(0..) {
            given(libc::posix_spawn_file_actions_adddup2(
                &mut actions.0,
                end.as_raw_fd(),
                number,
            ))?;
        }
        given(libc::posix_spawn_file_actions_addchdir_np(
            &mut actions.0,
            folder.as_ptr(),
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
        given(libc::posix_spawnattr_setpgroup(&mut attributes.0, 0))?;
        given(libc::posix_spawnattr_setflags(&mut attributes.0, flags))?;
    }
    let ready = Ready {
        _texts: [words, variables],
        program,
        argv,
        envp,
        actions,
        attributes,
        _stdio: stdio,
    };
    let limit = open_files::for_a_program();
    // Its name is for the library alone: what runs is said in `ready`.
    let mut command = Command::new("program");
    // SAFETY: this runs in the new process, and makes two system calls with what was made before: no
    // allocation, no lock (`posix_spawn` of macOS only puts its arguments in order on the stack).
    unsafe {
        command.pre_exec(move || {
            if let Some(limit) = limit {
                setrlimit(Resource::Nofile, limit)?;
            }
            Err(ready.become_it())
        });
    }
    // The handle neither ends nor collects the process when it is dropped.
    Ok(Pid::from_child(&command.spawn()?))
}
