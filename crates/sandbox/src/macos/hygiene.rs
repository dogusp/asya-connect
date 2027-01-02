//! What a worker does for itself before anything else: no core file, no debugger, no crash report.
//!
//! This stands for Linux's `PR_SET_DUMPABLE`. What it does not do, docs/PORT.md section 10 says:
//! whether another program of the user can still open the worker's memory with `task_for_pid`
//! depends on how the bundle is signed (measurement M4).

use std::io;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

use super::raw;
use crate::{ProcessError, open_files};

/// See [`hygiene`](crate::hygiene).
pub(crate) fn hygiene() -> Result<(), ProcessError> {
    let step = |step| move |source: io::Error| ProcessError::Hygiene { step, source };
    limit(Resource::Core, 0).map_err(step("turning core files off"))?;
    // What this process will be is not known yet, and a hard limit cannot be raised again. So this is
    // the highest one that any may have, and `lock` lowers it to its own before it reads anything that a
    // server wrote. Where the user lets programs have fewer, it is theirs.
    let hard = getrlimit(Resource::Nofile).maximum;
    limit(Resource::Nofile, before_the_lock(hard)).map_err(step("limiting open files"))?;
    raw::deny_attach().map_err(step("refusing debuggers"))?;
    raw::exit_on_crash().map_err(step("handling crashes"))
}

/// The limit on open files until the lock.
fn before_the_lock(hard: Option<u64>) -> u64 {
    hard.map_or(open_files::MOST, |hard| hard.min(open_files::MOST))
}

/// Limits this process to `most` open files for good. An error if the user lets programs have fewer.
pub(super) fn limit_open_files(most: u64) -> io::Result<()> {
    limit(
        Resource::Nofile,
        enough(most, getrlimit(Resource::Nofile).maximum)?,
    )
}

/// `most`, if the hard limit that is there lets a program have as many.
fn enough(most: u64, hard: Option<u64>) -> io::Result<u64> {
    match hard {
        Some(hard) if hard < most => Err(io::Error::other(format!(
            "programs may have {hard} open files here (`ulimit -n`), and this one needs {most}; set a \
             higher limit, or none"
        ))),
        _ => Ok(most),
    }
}

/// How closely the size of the address space is found.
const STEP: u64 = 1024 * 1024;
/// More than any address space.
const TOP: u64 = 1 << 62;

/// Limits this process's address space to the size it has and `room` bytes more (`RLIMIT_AS`). The
/// kernel looks at it for every new mapping (XNU, `vm_map_enter`).
///
/// The size includes the system's shared libraries, which are gigabytes, and the kernel takes no
/// limit below it (`vm_map_set_size_limit`). What `task_info` tells can be less than the size that
/// counts, as it leaves out what the system reserved (`vm_map_adjusted_size`). So the kernel itself
/// is asked: the smallest limit that it takes is the size. Another thread could take memory in the
/// middle of the search, so with more than one it is an error.
///
/// It is an error too where the user has set a hard limit for all programs that is lower than what
/// comes out: the worker would end in the middle of its work, as if it had crashed.
///
/// **Rests on M1**: that a worker finds room in it for its work, whatever Apple's memory allocator
/// reserves later.
pub(crate) fn m1_limit_memory(room: u64) -> io::Result<()> {
    only_thread(raw::thread_count()?)?;
    let hard = getrlimit(Resource::As).maximum;
    let top = hard.unwrap_or(TOP).min(TOP);
    let taken = |most| {
        setrlimit(
            Resource::As,
            Rlimit {
                current: Some(most),
                maximum: hard,
            },
        )
        .is_ok()
    };
    // The size itself can be more than the user lets programs have; then no limit below that is taken.
    if top < TOP && !taken(top) {
        return Err(no_room_at_all(top));
    }
    let size = smallest(top, taken).map_err(io::Error::other)?;
    limit(Resource::As, with_room(size, room, top)?)
}

fn only_thread(count: i32) -> io::Result<()> {
    if count == 1 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "the process has {count} threads, and its size can only be found while it has one"
        )))
    }
}

/// The user's own limit is lower than what the process has already.
fn no_room_at_all(top: u64) -> io::Error {
    io::Error::other(format!(
        "programs may take {} MiB of address space here (`ulimit -v`), and this one has more than that \
         before it does anything; set a higher limit, or none",
        top >> 20
    ))
}

/// `size` and `room`, if the user's own limit, or [`TOP`], lets a program have that much.
fn with_room(size: u64, room: u64, top: u64) -> io::Result<u64> {
    let needed = size.saturating_add(room);
    if needed <= top {
        return Ok(needed);
    }
    Err(io::Error::other(format!(
        "programs may take {} MiB of address space here (`ulimit -v`), and this one needs {} MiB; \
         set a higher limit, or none",
        top >> 20,
        needed.div_ceil(1 << 20)
    )))
}

/// The smallest number that is `taken`, [`STEP`] too much at most, if every larger one up to `top`
/// is taken as well.
///
/// No process is as small as [`STEP`]. A system that takes even that one takes every number, so it
/// does not look at them, and there would be no limit.
fn smallest(top: u64, taken: impl Fn(u64) -> bool) -> Result<u64, &'static str> {
    if !taken(top) {
        return Err("the system takes no limit on the address space");
    }
    let (mut refused, mut found) = (0, top);
    while found - refused > STEP {
        let middle = refused + (found - refused) / 2;
        if taken(middle) {
            found = middle;
        } else {
            refused = middle;
        }
    }
    if found <= STEP {
        return Err("the system takes every limit on the address space, so it enforces none");
    }
    Ok(found)
}

/// Sets both the limit and how far it could be raised again.
fn limit(resource: Resource, most: u64) -> io::Result<()> {
    setrlimit(
        resource,
        Rlimit {
            current: Some(most),
            maximum: Some(most),
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn the_smallest_limit_is_found(size in STEP + 1..TOP) {
            let found = smallest(TOP, |limit| limit >= size).unwrap();
            prop_assert!(found >= size && found - size <= STEP);
        }
    }

    #[test]
    fn open_files_are_limited_to_the_most_first_and_then_to_the_kind() {
        assert_eq!(before_the_lock(None), 384);
        assert_eq!(before_the_lock(Some(10_240)), 384);
        assert_eq!(before_the_lock(Some(256)), 256);
        assert_eq!(enough(128, Some(384)).unwrap(), 128);
        assert_eq!(enough(384, Some(384)).unwrap(), 384);
        assert_eq!(enough(384, None).unwrap(), 384);
        // An SSH session with fewer would fail in the middle of its work.
        let error = enough(384, Some(256)).unwrap_err().to_string();
        assert!(
            error.contains("have 256") && error.contains("needs 384"),
            "{error}"
        );
    }

    #[test]
    fn a_system_that_takes_no_limit_or_every_one_is_an_error() {
        let none = smallest(TOP, |_| false).unwrap_err();
        assert!(none.contains("takes no limit"), "{none}");
        // It looks at none of them.
        for top in [TOP, 4 << 30, STEP] {
            let every = smallest(top, |_| true).unwrap_err();
            assert!(every.contains("takes every limit"), "{every}");
        }
    }

    #[test]
    fn the_size_is_looked_for_with_one_thread_only() {
        only_thread(1).unwrap();
        for count in [0, 2, 17] {
            assert!(only_thread(count).is_err());
        }
        // This test runs on a thread of its own beside the first one, so nothing is limited.
        assert!(raw::thread_count().unwrap() >= 2);
        let error = m1_limit_memory(1 << 30).unwrap_err().to_string();
        assert!(error.contains("threads"), "{error}");
    }

    #[test]
    fn a_limit_of_the_users_own_that_is_too_low_is_an_error() {
        assert_eq!(with_room(5, 10, 15).unwrap(), 15);
        assert_eq!(with_room(5, 10, TOP).unwrap(), 15);
        let error = with_room(1, 4 << 30, 2 << 30).unwrap_err().to_string();
        assert!(
            error.contains("2048 MiB") && error.contains("4097 MiB"),
            "{error}"
        );
        assert!(with_room(u64::MAX, 1, TOP).is_err());
        let error = no_room_at_all(300 << 20).to_string();
        assert!(
            error.contains("300 MiB") && error.contains("`ulimit -v`"),
            "{error}"
        );
    }
}
