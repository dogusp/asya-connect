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
/// collected process refuses with `ESRCH`): it was not collected before the read, so the number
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
    match mismatch(&status) {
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

/// What in a worker's `/proc/<pid>/status` contradicts a confined worker, if anything: it must
/// be under a seccomp filter (mode 2), unable to gain privileges, and not traced.
fn mismatch(status: &str) -> Option<&'static str> {
    let field = |key: &str| proc_field(status, key);
    if field("Seccomp") != Some("2") {
        Some("no seccomp filter")
    } else if field("NoNewPrivs") != Some("1") {
        Some("no_new_privs is not set")
    } else if field("TracerPid") != Some("0") {
        Some("it is being traced")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_part_of_the_status_counts() {
        let confined =
            "Name:\tw\nTracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";
        assert_eq!(mismatch(confined), None);
        for (from, to, expected) in [
            ("Seccomp:\t2", "Seccomp:\t0", "no seccomp filter"),
            (
                "NoNewPrivs:\t1",
                "NoNewPrivs:\t0",
                "no_new_privs is not set",
            ),
            ("TracerPid:\t0", "TracerPid:\t4242", "it is being traced"),
        ] {
            assert_eq!(mismatch(&confined.replace(from, to)), Some(expected));
        }
        assert_eq!(
            mismatch("Seccomp_filters:\t2\nNoNewPrivs:\t1\nTracerPid:\t0\n"),
            Some("no seccomp filter")
        );
        assert_eq!(mismatch(""), Some("no seccomp filter"));
    }

    #[test]
    fn fields_are_read_by_their_exact_key() {
        let fdinfo = "pos:\t0\nPid:\t4242\nNSpid:\t4242\n";
        assert_eq!(proc_field(fdinfo, "Pid"), Some("4242"));
        assert_eq!(proc_field(fdinfo, "id"), None);
        assert_eq!(proc_field("", "Pid"), None);
    }
}
