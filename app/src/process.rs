//! The process's own protection, set first thing in `main`: before anything secret is read
//! and before any thread exists, so nothing that runs later can undo or race it. The main process
//! holds the opened vault, so other programs of the same user must not reach into it (ARCHITECTURE
//! section 2.1).
//!
//! | | What [`harden`] does |
//! | --- | --- |
//! | Linux (`process/linux.rs`) | not dumpable, no core dumps |
//! | Windows (`process/windows.rs`) | libraries from safe folders only, an access list of its own for it and each of its threads, no crash reports |
//! | macOS (`process/macos.rs`) | no debugger, no core dumps; the rest is the package's signature |
//!
//! Administrators are not kept out on any system.

use std::io;

#[cfg_attr(target_os = "linux", path = "process/linux.rs")]
#[cfg_attr(target_os = "macos", path = "process/macos.rs")]
#[cfg_attr(windows, path = "process/windows.rs")]
mod sys;

/// Why the process could not protect itself. Asya Connect then does not start.
#[derive(Debug, thiserror::Error)]
#[error("Asya Connect could not {step}: {source}")]
pub struct HardenError {
    /// What failed, as the rest of a sentence.
    step: &'static str,
    source: io::Error,
}

/// For `map_err`: what was being done.
fn step(step: &'static str) -> impl Fn(io::Error) -> HardenError {
    move |source| HardenError { step, source }
}

/// A protection that is missing and that Asya Connect starts without, in words for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing(String);

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Keeps the main process's memory, which holds the opened vault, to itself, as the system's file
/// beside this one says. Nothing of it is ever taken back. Returns what is missing all the same, to
/// be logged once there is a log.
///
/// # Errors
///
/// [`HardenError`] when the system refuses; Asya Connect then does not start.
pub fn harden() -> Result<Vec<Missing>, HardenError> {
    sys::harden()
}
