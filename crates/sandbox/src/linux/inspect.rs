//! What the kernel says about a worker, asked from outside ([`Worker::inspect`](crate::Worker::inspect)).

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use super::hygiene::status_size;
use super::raw;
use crate::InspectError;

/// What a worker may have at most once it is locked in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Allowed {
    /// How many bytes of memory it may take after the lock.
    pub(crate) room: u64,
    /// How many files it may have open.
    pub(crate) open_files: u64,
}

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
///
/// `allowed` is what its role and its kind of session say.
pub(crate) fn inspect(
    pid: u32,
    pidfd: BorrowedFd<'_>,
    allowed: Allowed,
) -> Result<(), InspectError> {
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
    // It has ended and waits to be collected: what its status still says is about no worker.
    if proc_field(&status, "State").is_some_and(|state| state.starts_with(['Z', 'X'])) {
        return Err(InspectError::Ended);
    }
    let own = std::fs::read_to_string("/proc/self/status")
        .map_err(no_answer("reading the main process's status"))?;
    match mismatch(&status, &limits, &own, allowed) {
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
/// and limited in its memory to what it had and the room more, and in its open files. `own` is the main
/// process's status.
fn mismatch(status: &str, limits: &str, own: &str, allowed: Allowed) -> Option<&'static str> {
    let field = |key: &str| proc_field(status, key);
    if field("Seccomp") != Some("2") {
        Some("no seccomp filter")
    } else if !has_own_filter(status, own) {
        Some("no seccomp filter of its own")
    } else if field("NoNewPrivs") != Some("1") {
        Some("no_new_privs is not set")
    } else if field("TracerPid") != Some("0") {
        Some("it is being traced")
    } else {
        match (limit_on(limits, MEMORY), limit_on(limits, OPEN_FILES)) {
            (None, _) => Some("its memory is not limited"),
            (Some(limit), _) if !fits_role(limit, status, allowed.room) => {
                Some("its memory may grow beyond what its role may take")
            }
            (_, None) => Some("its open files are not limited"),
            (_, Some(limit)) if limit > allowed.open_files => {
                Some("it may open more files than its kind of session may")
            }
            _ => None,
        }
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

/// The names of two limits in `/proc/<pid>/limits`.
const MEMORY: &str = "Max address space";
const OPEN_FILES: &str = "Max open files";

/// The higher one of the soft and the hard limit of this name, if both are numbers.
fn limit_on(limits: &str, name: &str) -> Option<u64> {
    let line = limits.lines().find_map(|line| line.strip_prefix(name))?;
    let mut numbers = line.split_whitespace().map(|limit| limit.parse::<u64>());
    let soft = numbers.next()?.ok()?;
    let hard = numbers.next()?.ok()?;
    Some(soft.max(hard))
}

/// Whether a limit is no higher than the one a worker sets for itself: its size at the lock and
/// `room`. That size is not known here, but it was never above `VmPeak`, the largest size so far. A
/// number alone says nothing: the user's shell may have set one for every program.
fn fits_role(limit: u64, status: &str, room: u64) -> bool {
    status_size(status, "VmPeak").is_some_and(|peak| limit <= peak.saturating_add(room))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LockRole, SessionKind};

    const FREE: &str = "Seccomp:\t0\nSeccomp_filters:\t0\n";
    /// What the worker may take, and a limit as it sets it: 500,000,000 bytes of its own and the room.
    const ROOM: u64 = 4_000_000_000;
    const ALLOWED: Allowed = Allowed {
        room: ROOM,
        open_files: 128,
    };
    const PEAK: &str = "VmPeak:\t  488282 kB\n";
    const LIMITED: &str = "Limit                     Soft Limit           Hard Limit           Units     \n\
         Max open files            128                  128                  files     \n\
         Max address space         4499998720           4499998720           bytes     \n";

    fn mismatch(status: &str, limits: &str, own: &str) -> Option<&'static str> {
        super::mismatch(status, limits, own, ALLOWED)
    }

    #[test]
    fn every_part_of_the_status_counts() {
        let confined = "Name:\tw\nVmPeak:\t  488282 kB\nTracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";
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
            |filters: &str| format!("{PEAK}TracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\n{filters}");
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
    fn both_limits_must_be_numbers() {
        let memory_limit = |limits: &str| limit_on(limits, MEMORY);
        assert_eq!(limit_on(LIMITED, OPEN_FILES), Some(128));
        assert_eq!(memory_limit(LIMITED), Some(4_499_998_720));
        for limits in ["unlimited unlimited", "5 unlimited", "unlimited 5", "5", ""] {
            let line = format!("Max address space         {limits}");
            assert_eq!(memory_limit(&line), None);
        }
        // Whoever may raise the soft one again has only the hard one.
        assert_eq!(memory_limit("Max address space 5 9 bytes"), Some(9));
        assert_eq!(memory_limit("Max address space 9 5 bytes"), Some(9));
        // As the kernel writes it for this process, whatever its limits are.
        let own = std::fs::read_to_string("/proc/self/limits").unwrap();
        for name in [MEMORY, OPEN_FILES] {
            assert!(own.lines().any(|line| line.starts_with(name)), "{name}");
        }
        let files = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        assert_eq!(limit_on(&own, OPEN_FILES), files.maximum);
    }

    #[test]
    fn the_limit_on_memory_is_the_one_of_the_role() {
        let confined = |peak: &str| {
            format!("{peak}TracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n")
        };
        let asked = |limit: u64, room: u64| {
            let limits = format!("Max open files 128 128\nMax address space {limit} {limit} bytes");
            super::mismatch(&confined(PEAK), &limits, FREE, Allowed { room, ..ALLOWED })
        };
        let too_high = Some("its memory may grow beyond what its role may take");
        let size = 488_282 * 1024;
        let (session, helper) = (LockRole::Session.memory(), LockRole::VaultClient.memory());
        for room in [session, helper] {
            assert_eq!(asked(size + room, room), None);
            assert_eq!(asked(size + room + 1, room), too_high);
            // It was smaller at the lock than it was before or is now.
            assert_eq!(asked(size / 2 + room, room), None);
            // The user's shell has set one for every program, and the worker none.
            assert_eq!(asked(64 << 30, room), too_high);
            assert_eq!(asked(u64::MAX, room), too_high);
        }
        // A helper that locked itself in as a session.
        assert_eq!(asked(size + session, helper), too_high);
        // Without its size nothing can be said for it.
        for peak in ["", "VmPeak:\tmany kB\n", "VmPeak:\t488282\n"] {
            let found = super::mismatch(&confined(peak), LIMITED, FREE, ALLOWED);
            assert_eq!(found, too_high, "{peak:?}");
        }
        // The kernel writes it for this process as it is read here.
        let own = std::fs::read_to_string("/proc/self/status").unwrap();
        assert!(status_size(&own, "VmPeak") >= status_size(&own, "VmSize"));
        assert!(status_size(&own, "VmSize") > Some(0));
    }

    #[test]
    fn the_limit_on_open_files_is_the_one_of_the_kind() {
        let status =
            format!("{PEAK}TracerPid:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n");
        let asked = |soft: &str, hard: &str, session: SessionKind| {
            let limits = LIMITED.replace("128                  128", &format!("{soft}    {hard}"));
            let allowed = Allowed {
                open_files: session.open_files(),
                ..ALLOWED
            };
            super::mismatch(&status, &limits, FREE, allowed)
        };
        let too_many = Some("it may open more files than its kind of session may");
        for session in [SessionKind::SshHop, SessionKind::Remote] {
            assert_eq!(asked("128", "128", session), None);
            // Fewer is no harm.
            assert_eq!(asked("32", "32", session), None);
            assert_eq!(asked("129", "129", session), too_many);
            // Locked in as the kind that may have more.
            assert_eq!(asked("384", "384", session), too_many);
            // It could raise the soft one again.
            assert_eq!(asked("128", "524288", session), too_many);
        }
        assert_eq!(asked("384", "384", SessionKind::Ssh), None);
        assert_eq!(asked("385", "385", SessionKind::Ssh), too_many);
        let none = Some("its open files are not limited");
        assert_eq!(asked("128", "unlimited", SessionKind::Ssh), none);
        let without: String = LIMITED
            .lines()
            .filter(|line| !line.starts_with(OPEN_FILES))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_eq!(super::mismatch(&status, &without, FREE, ALLOWED), none);
    }

    #[test]
    fn fields_are_read_by_their_exact_key() {
        let fdinfo = "pos:\t0\nPid:\t4242\nNSpid:\t4242\n";
        assert_eq!(proc_field(fdinfo, "Pid"), Some("4242"));
        assert_eq!(proc_field(fdinfo, "id"), None);
        assert_eq!(proc_field("", "Pid"), None);
    }
}
