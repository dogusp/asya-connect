//! The `asya-connect` executable; everything is in the library (`src/lib.rs`).

// A released program for Windows is one with a window: it opens no console. A debug build keeps one, for
// its log.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    asya_connect::run()
}
