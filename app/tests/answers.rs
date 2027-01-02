//! What the program says when it is started in a terminal and opens no window. It asks nothing of the
//! desktop and touches no folder of the user.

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
