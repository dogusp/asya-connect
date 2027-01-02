//! Windows and macOS: the same screen as the user's, with folders of its own.

use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use crate::common::TestResult;
use crate::common::screen::{SWITCH, Screen, wanted};

#[test]
fn a_program_under_test_has_a_home_of_its_own() -> TestResult {
    let screen = Screen::open()?;
    let mut command = Command::new("a program that is not started");
    command.env("QT_SCALE_FACTOR", "3");
    screen.place(&mut command)?;
    let value = |name: &str| {
        command
            .get_envs()
            .find(|(known, _)| *known == name)
            .and_then(|(_, value)| value)
    };
    assert_eq!(value("QT_SCALE_FACTOR"), None);
    for name in ["HOME", "LOCALAPPDATA"] {
        let folder = value(name).ok_or(name)?;
        assert!(Path::new(folder).is_dir(), "{name}");
        assert_ne!(std::env::var_os(name).as_deref(), Some(folder), "{name}");
    }
    let hidden = !wanted(std::env::var_os(SWITCH).as_deref())?;
    assert_eq!(
        value("QT_QPA_PLATFORM"),
        hidden.then_some(OsStr::new("offscreen"))
    );
    Ok(())
}
