//! Linux: what the kernel says in `/proc`.

use asya_connect_core::{ProcessError, StartError};

/// The code of a process that called `abort`: `SIGABRT`.
pub const ABORTED: i64 = 6;

/// A report without what holds the lock together, and one with a wall missing, are two things here.
pub fn refused_as_reduced(error: &StartError) -> bool {
    matches!(
        error,
        StartError::Process(ProcessError::ReducedIsolationRefused { isolation })
            if isolation.gaps().len() == 2
    )
}

/// One `Key:\tvalue` line of `/proc/<pid>/status`.
pub fn status_field(pid: u32, key: &str) -> String {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_else(|error| panic!("reading /proc/{pid}/status: {error}"));
    status
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{key}:")))
        .map(|value| value.trim().to_owned())
        .unwrap_or_else(|| panic!("no {key} in /proc/{pid}/status"))
}

/// Whether process `pid` is gone (collected, not a zombie).
pub fn process_gone(pid: u32) -> bool {
    !std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// The children of this process, from every thread's `children` list.
pub fn children() -> Vec<u32> {
    let mut children = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").expect("reading /proc/self/task") {
        let path = task.expect("a task").path().join("children");
        let list = std::fs::read_to_string(path).unwrap_or_default();
        children.extend(
            list.split_whitespace()
                .filter_map(|pid| pid.parse::<u32>().ok()),
        );
    }
    children
}

/// The descriptors this process has open.
pub fn open_handles() -> Option<Vec<String>> {
    let mut fds: Vec<String> = std::fs::read_dir("/proc/self/fd")
        .expect("reading /proc/self/fd")
        .filter_map(|entry| entry.ok())
        .map(|entry| {
            let target = std::fs::read_link(entry.path())
                .map(|target| target.display().to_string())
                .unwrap_or_default();
            format!("{}->{target}", entry.file_name().to_string_lossy())
        })
        .collect();
    fds.sort();
    Some(fds)
}
