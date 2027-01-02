//! Linux:
//!
//! - not dumpable: other processes of the same user cannot attach to it with `ptrace` or read
//!   `/proc/<pid>/mem`, and `/proc/<pid>` belongs to root. Set before any thread starts, because an
//!   attach made while the process was still dumpable survives the change;
//! - no core dumps (`RLIMIT_CORE` 0, soft and hard): a crash writes no copy of the memory to
//!   disk, and the limit cannot be raised again.

use std::io;

use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

use super::{HardenError, Missing, step};

pub(super) fn harden() -> Result<Vec<Missing>, HardenError> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(io::Error::from)
        .map_err(step("stop other programs from reading its memory"))?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(io::Error::from)
    .map_err(step("turn its core dumps off"))?;
    Ok(Vec::new())
}
