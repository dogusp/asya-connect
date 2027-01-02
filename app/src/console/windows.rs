//! Windows: a released Asya Connect is a program with a window, which has no console and so no standard
//! streams, unless they were redirected. It takes the console it was started from, if there is one, and
//! only for these words: a program that keeps it ends when that console is closed.

use crate::raw;

pub(super) fn prepare() -> bool {
    raw::has_output() || (raw::use_callers_console().is_ok() && raw::has_output())
}

pub(super) fn show(text: &str) {
    // Nothing is left to say it with.
    let _ = raw::show_error(crate::DISPLAY_NAME, text);
}
