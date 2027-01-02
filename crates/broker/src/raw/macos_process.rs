//! macOS: starting a program of the user's with `posix_spawn`, which closes every descriptor that it
//! was not told to keep, whoever made it (`POSIX_SPAWN_CLOEXEC_DEFAULT`), and copies nothing of this
//! process, which has threads.

use std::ffi::{CString, OsStr, OsString, c_char, c_int};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;

use rustix::process::Pid;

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

/// Starts `program` with these arguments and this environment alone, in `folder`, in a process group of
/// its own, with `stdio` as standard input, output and error and no other descriptor. No signal is
/// blocked or ignored. Returns once it runs.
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
        | libc::POSIX_SPAWN_SETPGROUP;
    let flags =
        libc::c_short::try_from(flags).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut pid = 0;
    // SAFETY: both objects are initialised, every text ends with a zero, both lists end with a null
    // pointer, and all of it lives until the end of this block. The signal sets are plain numbers that
    // the two calls fill. Group 0 stands for one with the new process's own number.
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
        given(libc::posix_spawn(
            &mut pid,
            program.as_ptr(),
            &actions.0,
            &attributes.0,
            argv.as_ptr(),
            envp.as_ptr(),
        ))?;
    }
    Pid::from_raw(pid).ok_or_else(|| io::Error::other("posix_spawn gave no process number"))
}
