//! Words for whoever started the program, before there is a window: the answers to `--help` and
//! `--version`, and why it does not start.

use std::io::Write as _;
use std::process::ExitCode;

#[cfg_attr(unix, path = "console/unix.rs")]
#[cfg_attr(windows, path = "console/windows.rs")]
mod sys;

/// Prints the answer to what was asked. A closed stream is not an error worth more than the exit
/// status.
pub(crate) fn answer(text: &str) -> ExitCode {
    sys::prepare();
    let mut out = std::io::stdout();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Says why Asya Connect does not start: where it was started from, or in a box where there is no such
/// place (`console/windows.rs`).
pub(crate) fn fail(text: &str) {
    if sys::prepare() {
        let _ = writeln!(std::io::stderr(), "asya-connect: {text}");
    } else {
        sys::show(text);
    }
}
