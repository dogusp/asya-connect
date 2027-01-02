//! Linux and macOS: the mode of the lock files, and links in their place.

use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

#[test]
fn lock_files_are_private_and_never_followed() {
    static QUEUE: Queue = Queue::new();
    let dir = tempfile::tempdir().unwrap();
    let files = Files::new(dir.path());
    let held = files.acquire(&QUEUE, far()).unwrap();
    let lock = dir.path().join(LOCK);
    for path in [&dir.path().join(GATE), &lock] {
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", path.display());
    }
    drop(held);
    // A link in place of a lock file is refused, and its target is not created.
    std::fs::remove_file(&lock).unwrap();
    symlink(dir.path().join("elsewhere"), &lock).unwrap();
    assert!(matches!(files.acquire(&QUEUE, far()), Err(Failure::Io(_))));
    assert!(!dir.path().join("elsewhere").exists());
    // The turn was given back after the failure.
    std::fs::remove_file(&lock).unwrap();
    assert!(files.acquire(&QUEUE, Instant::now() + LOCK_TIMEOUT).is_ok());
}
