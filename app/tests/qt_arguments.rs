//! Qt is told nothing of the command line but the program's name: an option of Qt's that a hostile link
//! brought in would load code (`-platformpluginpath`). The second process of this executable gets such
//! options, and Qt must start as if they were not there: with `-platform` it would end the process.

mod common;

// The library holds the C++ side; it is linked in explicitly.
extern crate asya_connect;

use std::process::{Command, ExitCode};

use common::screen::Screen;

/// Set for the second process, in which Qt starts.
const PLACED: &str = "ASYA_CONNECT_QT_ARGUMENTS_PLACED";

const HOSTILE: &[&str] = &[
    "--",
    "-platform",
    "made-up",
    "-platformpluginpath",
    "made-up-folder",
    "--platform=made-up",
];

fn starts() -> Result<bool, Box<dyn std::error::Error>> {
    let screen = Screen::open()?;
    let mut command = Command::new(std::env::current_exe()?);
    screen.place(&mut command)?;
    Ok(command.args(HOSTILE).env(PLACED, "1").status()?.success())
}

fn main() -> ExitCode {
    if std::env::var_os(PLACED).is_some() {
        assert!(std::env::args().any(|argument| argument == "-platform"));
        return if asya_connect::bridge::makes_application() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    match starts() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("Qt took its options from the command line, or did not start");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("Qt could not be started: {error}");
            ExitCode::FAILURE
        }
    }
}
