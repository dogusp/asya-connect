//! What the kernel says about a worker, asked from outside ([`Worker::inspect`](crate::Worker::inspect)).

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use super::raw;
use crate::InspectError;

/// What contradicts a confined worker with the number `pid` and the pidfd `pidfd`.
///
/// `/proc/<pid>/status` names a process by number, and a number is reused once its process is
/// collected. It is our worker's as long as the worker has not been collected yet, and only the
/// main process collects it: through the worker's handle (`waitid` on its pidfd), never with
/// `wait(-1)`, and SIGCHLD is never set to be ignored (which would make the kernel collect
/// children by itself). Nothing in Asya Connect may break that assumption. So the status is read
/// first, and then the pidfd must still reach the process (signal 0, which a zombie accepts and a
/// collected process refuses with `ESRCH`): it was not collected before the reads, so the number
/// was still its own. The pidfd's own `Pid:` (`/proc/self/fdinfo`) must name the same number.
pub(crate) fn inspect(pid: u32, pidfd: BorrowedFd<'_>) -> Result<(), InspectError> {
    let no_answer = |what| move |source: io::Error| InspectError::NoAnswer { what, source };
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            InspectError::Ended
        } else {
            no_answer("reading its status")(source)
        }
    })?;
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            InspectError::Ended
        } else {
            no_answer("reading its limits")(source)
        }
    })?;
    if !raw::reaches(pidfd).map_err(no_answer("reaching it"))? {
        return Err(InspectError::Ended);
    }
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .map_err(no_answer("reading its pidfd"))?;
    if proc_field(&fdinfo, "Pid") != Some(pid.to_string().as_str()) {
        return Err(InspectError::NotLocked {
            what: "its pidfd names another process",
        });
    }
    let own = std::fs::read_to_string("/proc/self/status")
        .map_err(no_answer("reading the main process's status"))?;
    match mismatch(&status, &limits, &own) {
        Some(what) => Err(InspectError::NotLocked { what }),
        None => Ok(()),
    }
}

/// The value of `key` in a `/proc` file of `Key:\tvalue` lines.
fn proc_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix(':'))
            .map(str::trim)
    })
}

/// What in a worker's `/proc/<pid>/status` and `limits` contradicts a confined worker, if anything:
/// it must be under a seccomp filter of its own (mode 2), unable to gain privileges, not traced,
/// and limited in its memory. `own` is the main process's status.
fn mismatch(status: &str, limits: &str, own: &str) -> Option<&'static str> {
    let field = |key: &str| proc_field(status, key);
    if field("Seccomp") != Some("2") {
        Some("no seccomp filter")
    } else if !has_own_filter(status, own) {
        Some("no seccomp filter of its own")
    } else if field("NoNewPrivs") != Some("1") {
        Some("no_new_privs is not set")
    } else if field("TracerPid") != Some("0") {
        Some("it is being traced")
    } else if !memory_is_limited(limits) {
        Some("its memory is not limited")
    } else {
        None
    }
}

/// Whether the worker is under more filters than the main process. Inside Flatpak (and in most
/// containers) the main process is filtered itself, and its children inherit that, `no_new_privs`
/// included: there a worker that did nothing for itself has "a filter" too.
///
/// A kernel before Linux 5.9 does not count filters. Then a filter is the worker's own only if the
/// main process has none.
fn has_own_filter(status: &str, own: &str) -> bool {
    let count = |text| proc_field(text, "Seccomp_filters")?.parse::<u64>().ok();
    match (count(status), count(own)) {
        (Some(worker), Some(main)) => worker > main,
        _ => proc_field(own, "Seccomp") == Some("0"),
    }
}

/// Whether both the soft and the hard limit on the address space are numbers.
fn memory_is_limited(limits: &str) -> bool {
    limits
        .lines()
        .find_map(|line| line.strip_prefix("Max address space"))
        .is_some_and(|line| {
            let limits: Vec<_> = line.split_whitespace().take(2).collect();
            limits.len() == 2 && limits.iter().all(|limit| limit.parse::<u64>().is_ok())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FREE: &str = "Seccomp:\t0\nSeccomp_filters:\t0\n";
    const LIMITED: &str = "Limit                     Soft Limit           Hard Limit           Units     \n\
         Max address space         4500000000           4500000000           bytes     \n";

    #[test]
    fn every_part_of_the_status_counts() {
        let confined =
            "Name:\tw\nTracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";
        assert_eq!(mismatch(confined, LIMITED, FREE), None);
        for (from, to, expected) in [
            ("Seccomp:\t2", "Seccomp:\t0", "no seccomp filter"),
            (
                "NoNewPrivs:\t1",
                "NoNewPrivs:\t0",
                "no_new_privs is not set",
            ),
            ("TracerPid:\t0", "TracerPid:\t4242", "it is being traced"),
        ] {
            assert_eq!(
                mismatch(&confined.replace(from, to), LIMITED, FREE),
                Some(expected)
            );
        }
        assert_eq!(
            mismatch(
                "Seccomp_filters:\t2\nNoNewPrivs:\t1\nTracerPid:\t0\n",
                LIMITED,
                FREE
            ),
            Some("no seccomp filter")
        );
        assert_eq!(mismatch("", LIMITED, FREE), Some("no seccomp filter"));
        assert_eq!(
            mismatch(confined, "", FREE),
            Some("its memory is not limited")
        );
    }

    /// Flatpak: the main process has a filter, and every child of it.
    #[test]
    fn an_inherited_filter_is_not_the_workers_own() {
        let status =
            |filters: &str| format!("TracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\n{filters}");
        let asked = |worker: &str, main: &str| mismatch(&status(worker), LIMITED, &status(main));
        let none = Some("no seccomp filter of its own");
        assert_eq!(
            asked("Seccomp_filters:\t1\n", "Seccomp_filters:\t1\n"),
            none
        );
        assert_eq!(
            asked("Seccomp_filters:\t1\n", "Seccomp_filters:\t2\n"),
            none
        );
        assert_eq!(
            asked("Seccomp_filters:\t3\n", "Seccomp_filters:\t1\n"),
            None
        );
        // A kernel that does not count them, or an answer that is no number.
        assert_eq!(asked("", ""), none);
        assert_eq!(
            asked("Seccomp_filters:\tmany\n", "Seccomp_filters:\t1\n"),
            none
        );
        assert_eq!(mismatch(&status(""), LIMITED, "Seccomp:\t0\n"), None);
        assert_eq!(mismatch(&status(""), LIMITED, ""), none);
    }

    #[test]
    fn both_limits_on_memory_must_be_numbers() {
        assert!(memory_is_limited(LIMITED));
        for limits in ["unlimited unlimited", "5 unlimited", "unlimited 5", "5", ""] {
            assert!(!memory_is_limited(&format!(
                "Max address space         {limits}"
            )));
        }
        // As the kernel writes it for this process, whatever its limits are.
        let own = std::fs::read_to_string("/proc/self/limits").unwrap();
        assert!(
            own.lines()
                .any(|line| line.starts_with("Max address space"))
        );
    }

    #[test]
    fn fields_are_read_by_their_exact_key() {
        let fdinfo = "pos:\t0\nPid:\t4242\nNSpid:\t4242\n";
        assert_eq!(proc_field(fdinfo, "Pid"), Some("4242"));
        assert_eq!(proc_field(fdinfo, "id"), None);
        assert_eq!(proc_field("", "Pid"), None);
    }
}
