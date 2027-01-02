//! What a worker does for itself before anything else: no core file, no debugger, no crash report.
//!
//! This stands for Linux's `PR_SET_DUMPABLE`. What it does not do, docs/PORT.md section 10 says:
//! whether another program of the user can still open the worker's memory with `task_for_pid`
//! depends on how the bundle is signed (measurement M4).

use std::io;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

use super::raw;
use crate::ProcessError;

/// The limit on open descriptors, as on Linux.
const MAX_OPEN_FILES: u64 = 128;

/// See [`hygiene`](crate::hygiene).
pub(crate) fn hygiene() -> Result<(), ProcessError> {
    let step = |step| move |source: io::Error| ProcessError::Hygiene { step, source };
    limit(Resource::Core, 0).map_err(step("turning core files off"))?;
    limit(Resource::Nofile, MAX_OPEN_FILES).map_err(step("limiting open files"))?;
    raw::deny_attach().map_err(step("refusing debuggers"))?;
    raw::exit_on_crash().map_err(step("handling crashes"))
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
/// is asked: the smallest limit that it takes is the size. The process must have one thread.
///
/// **Rests on M1**: that a worker finds room in it for its work, whatever Apple's memory allocator
/// reserves later.
pub(crate) fn m1_limit_memory(room: u64) -> io::Result<()> {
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
    let size = smallest(top, taken)
        .ok_or_else(|| io::Error::other("the system takes no limit on the address space"))?;
    limit(Resource::As, size.saturating_add(room).min(top))
}

/// The smallest number that is `taken`, [`STEP`] too much at most, if every larger one up to `top`
/// is taken as well.
fn smallest(top: u64, taken: impl Fn(u64) -> bool) -> Option<u64> {
    if !taken(top) {
        return None;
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
    Some(found)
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
        fn the_smallest_limit_is_found(size in 1..TOP) {
            let found = smallest(TOP, |limit| limit >= size).unwrap();
            prop_assert!(found >= size && found - size <= STEP);
        }
    }

    #[test]
    fn a_system_that_takes_no_limit_gives_none() {
        assert_eq!(smallest(TOP, |_| false), None);
    }
}
