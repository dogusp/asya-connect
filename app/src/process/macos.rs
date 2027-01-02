//! macOS:
//!
//! - no debugger (`PT_DENY_ATTACH`);
//! - no core dumps (`RLIMIT_CORE` 0, soft and hard);
//! - **not here but in the package**: that no other program of the user gets this one's `task_for_pid`,
//!   and with it its memory, is the hardened runtime of the signature, without the entitlement
//!   `com.apple.security.get-task-allow`. A program built by Cargo has no such signature and is open to
//!   the user's other programs.
//!
//! For developers: a build with debug assertions leaves the debugger out of it when
//! `ASYA_CONNECT_ALLOW_DEBUGGER=1` is set. A released one does not know the variable.

use std::ffi::OsStr;
use std::io;

use rustix::process::{Resource, Rlimit, setrlimit};

use super::{HardenError, Missing, step};
use crate::raw;

const ALLOW_DEBUGGER: &str = "ASYA_CONNECT_ALLOW_DEBUGGER";

fn debugger_allowed(development: bool, asked: Option<&OsStr>) -> bool {
    development && asked.is_some_and(|value| value == "1")
}

pub(super) fn harden() -> Result<Vec<Missing>, HardenError> {
    let mut missing = Vec::new();
    let asked = std::env::var_os(ALLOW_DEBUGGER);
    if debugger_allowed(cfg!(debug_assertions), asked.as_deref()) {
        missing.push(Missing(format!(
            "{ALLOW_DEBUGGER} is set: a debugger can read this process"
        )));
    } else {
        raw::deny_debuggers().map_err(step("keep debuggers out"))?;
    }
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(io::Error::from)
    .map_err(step("turn its core dumps off"))?;
    Ok(missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_debugger_is_let_in_only_in_a_build_for_developers_that_asks() {
        let one = Some(OsStr::new("1"));
        assert!(debugger_allowed(true, one));
        assert!(!debugger_allowed(false, one));
        assert!(!debugger_allowed(true, None));
        assert!(!debugger_allowed(true, Some(OsStr::new("yes"))));
    }
}
