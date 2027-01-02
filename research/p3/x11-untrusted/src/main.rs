//! S2: what the product's own code (`crates/platform`, `display`) finds at this computer's X server: whether it
//! makes authorizations for untrusted programs and keeps to them, and whether many can be had at once. It opens
//! connections and no window, reads nothing of anybody's, and says neither cookies nor paths.
//!
//! An argument is a file to write the answer to, for a start from the Finder, which has no terminal.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use asya_connect_platform::display::{Display, DisplayVariables, SetupAs, X11Access};

const PROGRAM: SetupAs = SetupAs {
    big_endian: false,
    major: 11,
    minor: 0,
};

/// As many X11 connections as a session may have.
const AT_ONCE: usize = 32;

/// What `DISPLAY` is, without a path in it: one of launchd's holds the user's temporary folder.
fn kind_of_display() -> String {
    match std::env::var("DISPLAY") {
        Err(_) => "not set".into(),
        Ok(value) if value.starts_with('/') => {
            let launchd = value.contains("com.apple.launchd");
            format!("a path{}", if launchd { " of launchd" } else { "" })
        }
        Ok(value) => value,
    }
}

async fn ask() -> String {
    let mut said = String::new();
    let mut line = |text: String| {
        let _ = writeln!(said, "{text}");
    };
    line(format!("DISPLAY: {}", kind_of_display()));
    #[cfg(unix)]
    line(format!(
        "/tmp/.X11-unix/X0: {}",
        if Path::new("/tmp/.X11-unix/X0").exists() {
            "there"
        } else {
            "not there"
        }
    ));
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let variables = DisplayVariables::from_environment(home);
    let began = Instant::now();
    let display = match Display::find(&variables).await {
        Ok(display) => display,
        Err(error) => {
            line(format!("no display: {error}"));
            return said;
        }
    };
    line(format!("found after {} ms", began.elapsed().as_millis()));
    line(format!(
        "tells untrusted programs apart: {}",
        display.tells_untrusted_apart()
    ));
    line(match display.open(X11Access::Full, PROGRAM).await {
        Ok(_) => "full access: opens".into(),
        Err(error) => format!("full access: {error}"),
    });

    let began = Instant::now();
    let mut held = Vec::new();
    let mut failed = None;
    while held.len() < AT_ONCE && failed.is_none() {
        match display.open(X11Access::Untrusted, PROGRAM).await {
            Ok(stream) => held.push(stream),
            Err(error) => failed = Some(error),
        }
    }
    line(format!(
        "untrusted, held at once: {} of {AT_ONCE}, in {} ms{}",
        held.len(),
        began.elapsed().as_millis(),
        failed.map_or(String::new(), |error| format!("; then: {error}"))
    ));
    said
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let said = ask().await;
    match std::env::args_os().nth(1) {
        Some(file) => std::fs::write(Path::new(&file), said),
        None => {
            print!("{said}");
            Ok(())
        }
    }
}
