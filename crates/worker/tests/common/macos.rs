//! macOS: what the system's own programs and `/dev/fd` say.

use asya_connect_core::{ProcessError, StartError};
use rustix::process::{Pid, test_kill_process};

/// The code of a process that called `abort`: `SIGABRT`.
pub const ABORTED: i64 = 6;

/// There is no reduced lock: a report that lacks anything is no lock.
pub fn refused_as_reduced(error: &StartError) -> bool {
    matches!(error, StartError::Process(ProcessError::NoLock))
}

/// Whether process `pid` is gone (collected, not a zombie).
pub fn process_gone(pid: u32) -> bool {
    let pid = i32::try_from(pid).ok().and_then(Pid::from_raw);
    test_kill_process(pid.expect("a process number")) == Err(rustix::io::Errno::SRCH)
}

/// The children of this process. `pgrep` does not count itself.
pub fn children() -> Vec<u32> {
    let listed = std::process::Command::new("/usr/bin/pgrep")
        .args(["-P", &std::process::id().to_string()])
        .output()
        .expect("pgrep runs");
    // 1: there is none.
    assert!(matches!(listed.status.code(), Some(0 | 1)), "{listed:?}");
    String::from_utf8_lossy(&listed.stdout)
        .split_whitespace()
        .filter_map(|pid| pid.parse().ok())
        .collect()
}

/// The descriptors this process has open.
pub fn open_handles() -> Option<Vec<String>> {
    let mut fds: Vec<String> = std::fs::read_dir("/dev/fd")
        .expect("reading /dev/fd")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    fds.sort();
    Some(fds)
}
