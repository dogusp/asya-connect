//! Windows: access lists.

use std::process::Command;

use super::*;

/// What `icacls` names as open to everybody (`S-1-1-0`, whose name depends on the language).
fn is_open_to_everybody(path: &Path) -> bool {
    let output = Command::new("icacls")
        .arg(path)
        .args(["/findsid", "*S-1-1-0"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).contains(DEFAULT_SOURCE_DIR)
}

#[test]
fn a_folder_everybody_can_read_is_made_private() {
    let dir = tempfile::tempdir().unwrap();
    let location = dir.path().join(DEFAULT_SOURCE_DIR);
    std::fs::create_dir(&location).unwrap();
    let status = Command::new("icacls")
        .arg(&location)
        .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(is_open_to_everybody(&location));
    create(&location, None).unwrap();
    assert!(!is_open_to_everybody(&location));
}
