//! Linux: starting a program of the user's. The standard library does it, all but two things: every
//! descriptor of this process is kept from the program, whoever made it and however, and the program gets
//! the limit of open files that this process was started with (`open_files.rs`).

use std::ffi::OsString;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use rustix::process::{Pid, Resource, setrlimit};

use crate::open_files;

/// Starts `program` with these arguments and this environment alone, in `folder`, in a process group of
/// its own, with `stdio` as standard input, output and error and no other descriptor. No signal is
/// blocked and `SIGPIPE` is not ignored. Returns once it runs.
///
/// A script without a first line that names its interpreter is run by `/bin/sh`, as `execvp(3)` does; its
/// arguments arrive as they are.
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
    let [input, output, errors] = stdio;
    let mut command = Command::new(program);
    command
        .args(arguments)
        .env_clear()
        .envs(environment.iter().map(|(name, value)| (name, value)))
        .current_dir(folder)
        .process_group(0)
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output))
        .stderr(Stdio::from(errors));
    let limit = open_files::for_a_program();
    // SAFETY: this runs in the new process before the program does, and makes two system calls with
    // plain numbers: no allocation, no lock. The descriptors from 3 up are only marked, so the library's
    // own still does its work.
    unsafe {
        command.pre_exec(move || {
            if let Some(limit) = limit {
                setrlimit(Resource::Nofile, limit)?;
            }
            let marked = libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
            if marked == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    // The handle neither ends nor collects the process when it is dropped.
    Ok(Pid::from_child(&command.spawn()?))
}
