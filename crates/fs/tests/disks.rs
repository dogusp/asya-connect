//! Disks that promise less. They need one: a folder on it is named by a variable, and the tests are
//! run with `--ignored` (docs/PORT.md, 9).
//!
//! - `ASYA_CONNECT_FS_FAT`: a folder on a FAT or exFAT disk;
//! - `ASYA_CONNECT_FS_SHARE`: a folder on an NFS or SMB share.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "the helpers of a test fail it by panicking"
)]

mod common;

use std::path::PathBuf;

use asya_connect_fs::{Folder, FsError, Privacy, Replace, Rights, Synced};
use common::{name, names, text};

fn folder_named_by(variable: &str) -> (tempfile::TempDir, Folder) {
    let disk = PathBuf::from(std::env::var_os(variable).expect("names a folder on such a disk"));
    let root = tempfile::tempdir_in(disk).unwrap();
    let folder = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    (root, folder)
}

/// What sources need of any disk a user puts one on.
fn everything_sources_do(folder: &Folder) {
    assert!(folder.is_writable().unwrap());
    let first = folder.write(&name("a"), b"one", Replace::New).unwrap();
    assert_ne!(first.folder, Synced::Failed);
    assert!(matches!(
        folder.write(&name("a"), b"two", Replace::New),
        Err(FsError::AlreadyExists)
    ));
    let second = folder
        .write(&name("a"), b"three", Replace::Existing)
        .unwrap();
    let (bytes, signature) = folder.read(&name("a"), 100).unwrap().unwrap();
    assert_eq!(bytes, b"three");
    assert_eq!(signature, second.signature);
    folder.make(&name("folder")).unwrap();
    let inside = folder.sub(&name("folder")).unwrap();
    folder.rename_new(&name("a"), &inside, &name("b")).unwrap();
    let _ = folder.write(&name("a"), b"four", Replace::New).unwrap();
    assert!(matches!(
        folder.rename_new(&name("a"), &inside, &name("b")),
        Err(FsError::AlreadyExists)
    ));
    assert_eq!(text(&inside, &name("b")).unwrap(), "three");
    drop(inside);
    folder
        .rename_new(&name("folder"), folder, &name("renamed"))
        .unwrap();
    folder.rename_new(&name("a"), folder, &name("A")).unwrap();
    assert_eq!(names(folder), ["A", "renamed"]);
    assert!(folder.remove_all(&name("renamed")).unwrap());
    assert!(folder.remove_file(&name("A")).unwrap());
    assert!(names(folder).is_empty());
}

#[test]
#[ignore = "needs a FAT disk, named by ASYA_CONNECT_FS_FAT"]
fn a_disk_without_rights() {
    let (root, folder) = folder_named_by("ASYA_CONNECT_FS_FAT");
    everything_sources_do(&folder);
    let volume = folder.volume().unwrap();
    assert_eq!(volume.rights, Rights::NotKept);
    assert!(volume.kind.is_local());
    let private = Folder::open(root.path(), Privacy::Private);
    if cfg!(target_os = "linux") {
        // The desktop mounts it for its user alone.
        let private = private.unwrap();
        let _ = private.write(&name("file"), b"", Replace::New).unwrap();
        assert!(private.secure(&name("file")).unwrap());
        let lock = private.lock(&name("lock")).unwrap();
        assert!(lock.try_exclusive().unwrap());
    } else {
        assert!(matches!(private, Err(FsError::NoRights)), "{private:?}");
        assert!(matches!(Folder::claim(root.path()), Err(FsError::NoRights)));
    }
}

#[test]
#[ignore = "needs a share, named by ASYA_CONNECT_FS_SHARE"]
fn a_disk_of_a_server() {
    let (_root, folder) = folder_named_by("ASYA_CONNECT_FS_SHARE");
    assert!(!folder.volume().unwrap().kind.is_local());
    everything_sources_do(&folder);
    let lock = folder.lock(&name("lock")).unwrap();
    assert!(lock.try_shared().unwrap());
    assert!(lock.try_exclusive().unwrap());
    lock.release().unwrap();
}
