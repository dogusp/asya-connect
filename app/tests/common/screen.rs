//! Where a test that opens the window shows it (CLAUDE.md, "On the computer's own screen").
//!
//! - `ASYA_CONNECT_ON_SCREEN=1`: on this computer's screen. On Linux that is a display of the
//!   test's own, one window on the desktop (`screen/linux.rs`); on Windows and macOS the windows
//!   open among the user's (`screen/other.rs`).
//! - Not set, as in CI, which has no screen: Qt's `offscreen` platform.
//! - Anything else, or `1` where it cannot be had: an error. Never a hidden run in its place.
//!
//! Shown or hidden, the program gets an environment made anew: a home and folders of its own and the
//! few variables it cannot run without. The owner's settings change no result, and nothing is
//! written into the owner's folders.

use std::ffi::OsStr;
use std::process::Command;

#[cfg_attr(target_os = "linux", path = "screen/linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "screen/other.rs")]
mod sys;

pub use sys::*;

/// The switch.
pub const SWITCH: &str = "ASYA_CONNECT_ON_SCREEN";

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Whether the tests are to be seen, from the value of [`SWITCH`].
pub fn wanted(value: Option<&OsStr>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(value) => Err(format!(
            "{SWITCH} is {}: set it to 1 to show the tests on this screen, or leave it unset",
            value.display()
        )),
    }
}

/// Gives `command` an empty environment but for the variables named.
fn only_these(command: &mut Command, kept: &[&str]) {
    command.env_clear();
    for name in kept {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}
