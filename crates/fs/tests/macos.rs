//! macOS: access lists, which count more than a file's mode.

#![cfg(target_os = "macos")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "the helpers of a test fail it by panicking"
)]

mod common;

use std::path::Path;
use std::process::Command;

use asya_connect_fs::{
    Folder, FsError, Marked, Privacy, Replace, Unsafe, UnsafeWhy, VolumeKind, check_program,
    mark_downloaded,
};
use common::{name, private};

fn allow(path: &Path, entry: &str) {
    let status = Command::new("/bin/chmod")
        .args(["+a", entry])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

/// What `ls` shows of a file's access list, a line for each entry.
fn list(path: &Path) -> Vec<String> {
    let output = Command::new("/bin/ls")
        .arg("-lde")
        .arg(path)
        .output()
        .unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .skip(1)
        .map(str::to_owned)
        .collect()
}

fn is_refused_for_its_list(result: Result<Folder, FsError>) -> bool {
    matches!(
        result,
        Err(FsError::Unsafe(Unsafe {
            why: UnsafeWhy::AccessList,
            ..
        }))
    )
}

#[test]
fn a_list_that_lets_others_in_is_seen_behind_a_private_mode() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("folder");
    Folder::create(&path, Privacy::Private).unwrap();
    // What every home folder has: it forbids, and that is no reason.
    allow(&path, "everyone deny delete");
    private(&path);
    allow(&path, "everyone allow list,search,file_inherit");
    assert!(is_refused_for_its_list(Folder::open(
        &path,
        Privacy::Private
    )));
    Folder::claim(&path).unwrap();
    assert!(list(&path).is_empty(), "{:?}", list(&path));
}

#[test]
fn a_folder_above_may_let_others_look_but_not_change() {
    let root = tempfile::tempdir().unwrap();
    let above = root.path().join("above");
    let path = above.join("folder");
    Folder::create(&path, Privacy::Private).unwrap();
    allow(&above, "everyone allow list,search");
    private(&path);
    allow(&above, "everyone allow delete_child");
    assert!(is_refused_for_its_list(Folder::open(
        &path,
        Privacy::Private
    )));
}

/// A folder gives its list to what is made in it. Ours takes it off before anything is in there.
#[test]
fn a_new_private_folder_has_no_list_from_above() {
    let root = tempfile::tempdir().unwrap();
    allow(
        root.path(),
        "everyone allow read,write,list,search,add_file,file_inherit,directory_inherit",
    );
    let shared = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    shared.make(&name("shared")).unwrap();
    assert!(!list(&root.path().join("shared")).is_empty());
    // The folder above lets others in here, so this cannot be opened as private; but what is made
    // has no list.
    let path = root.path().join("private");
    assert!(is_refused_for_its_list(Folder::create(
        &path,
        Privacy::Private
    )));
    assert!(list(&path).is_empty());
}

/// What a file got from its folder before that was ours alone must not keep it from being used for
/// ever.
#[test]
fn securing_takes_the_list_of_a_file_off() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("folder");
    Folder::create(&path, Privacy::Private).unwrap();
    allow(
        &path,
        "everyone allow read,write,list,search,file_inherit,directory_inherit",
    );
    std::fs::write(path.join("file"), b"").unwrap();
    assert!(!list(&path.join("file")).is_empty());
    let folder = Folder::claim(&path).unwrap();
    assert!(folder.secure(&name("file")).unwrap());
    assert!(list(&path.join("file")).is_empty());
}

#[test]
fn a_lock_file_gets_no_list_from_a_shared_folder() {
    let root = tempfile::tempdir().unwrap();
    allow(
        root.path(),
        "everyone allow read,write,list,search,file_inherit",
    );
    let shared = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    let _lock = shared.lock(&name("lock")).unwrap();
    assert!(list(&root.path().join("lock")).is_empty());
}

#[test]
fn a_shared_file_keeps_its_own_list_when_it_is_replaced() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("file");
    std::fs::write(&path, b"old").unwrap();
    allow(&path, "everyone deny append");
    allow(&path, "everyone allow read");
    let before = list(&path);
    assert_eq!(before.len(), 2);
    let shared = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    let _ = shared
        .write(&name("file"), b"new", Replace::Existing)
        .unwrap();
    assert_eq!(list(&path), before);
}

/// A list that forbids changing marks, rights and the list itself does not keep the owner from giving
/// the new file its mode.
#[test]
fn a_list_that_forbids_changing_rights_goes_along_with_the_mode() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("file");
    std::fs::write(&path, b"old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    allow(&path, "everyone deny writeattr,writeextattr,writesecurity");
    let before = list(&path);
    let shared = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    let _ = shared
        .write(&name("file"), b"new", Replace::Existing)
        .unwrap();
    assert_eq!(list(&path), before);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
}

/// A file that nobody may remove cannot be replaced either. The new one got the same list, and must
/// not stay behind for that; nor one that got such a list from the folder.
#[test]
fn a_list_that_forbids_removing_leaves_no_temporary_file() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("file");
    std::fs::write(&path, b"old").unwrap();
    allow(&path, "everyone deny delete");
    let before = list(&path);
    let shared = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    for _ in 0..2 {
        let result = shared.write(&name("file"), b"new", Replace::Existing);
        assert!(matches!(result, Err(FsError::Denied(_))), "{result:?}");
        assert_eq!(common::names(&shared), ["file"]);
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"old");
    assert_eq!(list(&path), before);

    allow(root.path(), "everyone deny delete,file_inherit");
    let result = shared.write(&name("other"), b"new", Replace::New);
    assert!(matches!(result, Err(FsError::Denied(_))), "{result:?}");
    assert_eq!(common::names(&shared), ["file"]);
    // So that the folders of the test can be removed.
    for path in [&path, root.path()] {
        let status = Command::new("/bin/chmod").arg("-N").arg(path).status();
        assert!(status.unwrap().success());
    }
}

#[test]
fn programs_of_the_system_and_of_administrators_can_be_started() {
    // `/Applications` can be written by the group `admin`.
    for program in ["/bin/ls", "/Applications/Safari.app/Contents/MacOS/Safari"] {
        if Path::new(program).exists() {
            check_program(Path::new(program)).unwrap();
        }
    }
}

#[test]
fn the_disk_is_in_this_computer() {
    let folder = Folder::open(Path::new("/"), Privacy::AsTheFolder).unwrap();
    let volume = folder.volume().unwrap();
    assert_eq!(volume.kind, VolumeKind::Local);
    assert!(volume.read_only, "the system's own disk is sealed");
}

/// What the system says of a file's mark.
fn mark_of(path: &Path) -> String {
    let output = Command::new("/usr/bin/xattr")
        .args(["-p", "com.apple.quarantine"])
        .arg(path)
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
fn a_download_is_marked_while_it_is_empty() {
    let root = tempfile::tempdir().unwrap();
    let folder = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    let file = folder.create_file(&name("new.part")).unwrap().into_file();
    assert_eq!(mark_downloaded(&file).unwrap(), Marked::Yes);
    drop(file);
    let mark = mark_of(&root.path().join("new.part"));
    assert!(mark.starts_with("0081;"), "{mark}");
    assert!(mark.ends_with(";Asya Connect;"), "{mark}");
}

#[test]
fn a_mark_that_asks_stays_and_an_approved_one_is_replaced() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("file");
    std::fs::write(&path, b"text").unwrap();
    for (there, stays) in [
        ("0081;5f0a1b2c;Browser;made up", true),
        ("00c1;5f0a1b2c;Browser;made up", false),
    ] {
        let status = Command::new("/usr/bin/xattr")
            .args(["-w", "com.apple.quarantine", there])
            .arg(&path)
            .status();
        assert!(status.unwrap().success());
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(mark_downloaded(&file).unwrap(), Marked::Yes);
        assert_eq!(mark_of(&path) == there, stays);
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"text");
}
