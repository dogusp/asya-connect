//! Words for whoever started the program, before there is a window: the answers to `--help`, `--version`
//! and `--check-isolation`, and why it does not start.

use std::io::Write as _;
use std::process::ExitCode;

#[cfg_attr(unix, path = "console/unix.rs")]
#[cfg_attr(windows, path = "console/windows.rs")]
mod sys;

/// Prints the answer to what was asked. A closed stream is not an error worth more than the exit
/// status.
pub(crate) fn answer(text: &str) -> ExitCode {
    match print(text) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Prints an answer whose exit status says something of its own, which a closed stream does not change.
pub(crate) fn answer_with(text: &str, status: u8) -> ExitCode {
    let _ = print(text);
    ExitCode::from(status)
}

fn print(text: &str) -> std::io::Result<()> {
    sys::prepare();
    let mut out = std::io::stdout();
    out.write_all(text.as_bytes())?;
    out.flush()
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
