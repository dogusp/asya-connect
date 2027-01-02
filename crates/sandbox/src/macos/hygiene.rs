//! What a worker does for itself before anything else: no core file, no debugger, no crash report.
//!
//! This stands for Linux's `PR_SET_DUMPABLE`. What it does not do, docs/PORT.md section 10 says:
//! whether another program of the user can still open the worker's memory with `task_for_pid`
//! depends on how the bundle is signed (measurement M4).

use std::io;

use rustix::process::{Resource, Rlimit, setrlimit};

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
