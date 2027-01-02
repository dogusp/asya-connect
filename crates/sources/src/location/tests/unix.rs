//! Linux and macOS: permission bits.

use std::os::unix::fs::PermissionsExt;

use super::*;

fn set(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn existing_folders_are_made_private_and_nothing_else_is_touched() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let location = data.join(DEFAULT_SOURCE_DIR);
    std::fs::create_dir_all(&location).unwrap();
    set(dir.path(), 0o755);
    set(&data, 0o755);
    set(&location, 0o750);
    create(&location, Some(data.clone())).unwrap();
    assert_eq!((mode(&data), mode(&location)), (0o700, 0o700));
    // The folder above is not ours.
    assert_eq!(mode(dir.path()), 0o755);
    // Never loosened: an owner without write keeps it so.
    set(&location, 0o500);
    create(&location, Some(data.clone())).unwrap();
    assert_eq!(mode(&location), 0o500);
    set(&location, 0o700);
    // Another location's parent is not Asya Connect's folder and is left alone.
    let other = dir.path().join("elsewhere/connections");
    std::fs::create_dir_all(&other).unwrap();
    set(other.parent().unwrap(), 0o755);
    create(&other, Some(data)).unwrap();
    assert_eq!(mode(other.parent().unwrap()), 0o755);
    assert_eq!(mode(&other), 0o700);
}

#[test]
fn a_folder_others_could_replace_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let location = dir.path().join(DEFAULT_SOURCE_DIR);
    std::fs::create_dir(&location).unwrap();
    // The folder above is not ours to change, and lets them put another one in this one's place.
    set(dir.path(), 0o777);
    let error = create(&location, None).unwrap_err();
    assert!(matches!(error, FsError::Unsafe(_)), "{error:?}");
    set(dir.path(), 0o700);
}
