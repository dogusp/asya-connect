//! What the program says when it is started in a terminal and opens no window. It asks nothing of the
//! desktop and touches no folder of the user.

use std::path::Path;
use std::process::{Command, Output, Stdio};

fn ask(arguments: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_asya-connect"))
        .args(arguments)
        .stdin(Stdio::null())
        .output()
}

#[test]
fn it_says_its_version_and_its_options() -> std::io::Result<()> {
    let version = ask(&["--version"])?;
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        concat!("Asya Connect ", env!("CARGO_PKG_VERSION"), "\n")
    );
    let help = ask(&["--help"])?;
    assert!(help.status.success());
    assert_eq!(
        String::from_utf8_lossy(&help.stdout),
        asya_connect::cli::USAGE
    );
    Ok(())
}

/// A real session's process, as the computers that run these tests can lock it in completely
/// (`.github/scripts/sandbox-environment.sh`). It needs no desktop, and leaves nothing in the user's folders.
#[test]
fn it_says_how_sessions_are_locked_in() -> Result<(), Box<dyn std::error::Error>> {
    let program = Path::new(env!("CARGO_BIN_EXE_asya-connect"));
    let worker = format!("asya-connect-worker{}", std::env::consts::EXE_SUFFIX);
    if !program.with_file_name(worker).is_file() {
        return Err("build the worker first: cargo build -p asya-connect-worker".into());
    }
    let home = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let mut command = Command::new(program);
    command.arg("--check-isolation").stdin(Stdio::null());
    for folder in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        command.env(folder, home.path());
    }
    for desktop in ["DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"] {
        command.env_remove(desktop);
    }
    let checked = command.output()?;
    let said = String::from_utf8_lossy(&checked.stdout);
    let log = String::from_utf8_lossy(&checked.stderr);
    assert_eq!(checked.status.code(), Some(0), "{said}{log}");
    assert!(said.starts_with("isolation: full\n"), "{said}{log}");
    assert!(!said.contains("gap: "), "{said}");
    let own = if cfg!(target_os = "linux") {
        "\nseccomp: yes\n"
    } else if cfg!(windows) {
        "\ncontainer: yes\n"
    } else {
        "\nprofile: yes\n"
    };
    assert!(said.contains(own), "{said}");
    assert_eq!(std::fs::read_dir(home.path())?.count(), 0);
    Ok(())
}

/// Nothing starts, and what was meant as a link is not repeated: it may hold a password, and this goes
/// to the desktop's log.
#[test]
fn what_it_does_not_understand_starts_nothing() -> std::io::Result<()> {
    for arguments in [
        &["--no-such-option"][..],
        &["--", "ssh://user:secret @host"],
    ] {
        let refused = ask(arguments)?;
        assert_eq!(refused.status.code(), Some(2), "{arguments:?}");
        let said = String::from_utf8_lossy(&refused.stderr);
        assert!(said.starts_with("asya-connect: "), "{said}");
        assert!(!said.contains("secret"), "{said}");
    }
    Ok(())
}
