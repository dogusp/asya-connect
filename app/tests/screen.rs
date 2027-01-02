//! The tests' own screen (`common/screen.rs`): what the switch means, that a hidden run never
//! takes the place of one that was to be seen, and that a program under test knows no display,
//! bus or folder of the desktop.

mod common;

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use common::TestResult;
use common::screen::{Screen, compositor, desktop_socket, wanted};

#[test]
fn only_one_shows_the_tests_and_anything_odd_is_an_error() {
    assert_eq!(wanted(None), Ok(false));
    assert_eq!(wanted(Some(OsStr::new("1"))), Ok(true));
    for odd in ["", "0", "yes", " 1"] {
        assert!(wanted(Some(OsStr::new(odd))).is_err(), "{odd:?}");
    }
}

#[test]
fn the_desktop_is_found_by_name_and_by_path() {
    let runtime = Some(OsStr::new("/run/user/7"));
    assert_eq!(
        desktop_socket(Some(OsStr::new("wayland-1")), runtime).as_deref(),
        Ok(Path::new("/run/user/7/wayland-1"))
    );
    assert_eq!(
        desktop_socket(Some(OsStr::new("/tmp/w")), None).as_deref(),
        Ok(Path::new("/tmp/w"))
    );
    for (display, runtime) in [
        (None, runtime),
        (Some(OsStr::new("")), runtime),
        (Some(OsStr::new("wayland-1")), None),
        (Some(OsStr::new("wayland-1")), Some(OsStr::new("run"))),
    ] {
        assert!(desktop_socket(display, runtime).is_err(), "{display:?}");
    }
}

#[test]
fn the_compositor_is_a_window_on_the_desktop_and_never_hidden() {
    let command = compositor(Path::new("/run/user/7/wayland-1"));
    let after = |option: &str| {
        let at = command.iter().position(|argument| argument == option)?;
        command.get(at + 1)?.to_str()
    };
    assert_eq!(after("--wayland-display"), Some("/run/user/7/wayland-1"));
    assert_eq!(after("--socket"), Some("wayland-0"));
    assert!(!command.iter().any(|argument| argument == "--virtual"));
}

#[test]
fn a_program_under_test_knows_nothing_of_the_desktop() -> TestResult {
    let screen = Screen::open()?;
    let mut command = Command::new("env");
    command.env("WAYLAND_SOCKET", "9");
    screen.place(&mut command)?;
    let output = command.output()?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    let seen: HashMap<&str, &str> = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    for name in [
        "DISPLAY",
        "WAYLAND_SOCKET",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_ACTIVATION_TOKEN",
        "DESKTOP_STARTUP_ID",
        "XDG_CURRENT_DESKTOP",
        "SSH_AUTH_SOCK",
        "QT_IM_MODULE",
        "QT_SCALE_FACTOR",
    ] {
        assert!(!seen.contains_key(name), "{name} reached the program");
    }
    for name in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        let folder = seen.get(name).ok_or(name)?;
        assert!(Path::new(folder).is_dir(), "{name}");
        assert_ne!(
            std::env::var_os(name).as_deref(),
            Some(OsStr::new(folder)),
            "{name}"
        );
    }
    // Where it opens is its own display or none, never the desktop's.
    if let Some(display) = seen.get("WAYLAND_DISPLAY") {
        assert_eq!(seen.get("QT_QPA_PLATFORM"), Some(&"wayland"));
        let desktop = desktop_socket(
            std::env::var_os("WAYLAND_DISPLAY").as_deref(),
            std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        )?;
        assert_ne!(Path::new(display), desktop);
    } else {
        assert_eq!(seen.get("QT_QPA_PLATFORM"), Some(&"offscreen"));
    }
    Ok(())
}
