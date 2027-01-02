//! The store on disk on Windows: access lists, junctions, long paths, files other programs hold.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

mod common;

use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::time::UNIX_EPOCH;

use asya_connect_fs::{Folder, Privacy};
use asya_connect_model::{ConnectionId, PowersDigest, SourceId};
use asya_connect_state::{ConnectionKey, Damage, IoStep, StateError, Store};
use common::{folder, sibling};

fn key() -> ConnectionKey {
    ConnectionKey::new(SourceId::generate(), ConnectionId::generate())
}

fn digest() -> PowersDigest {
    PowersDigest::from_bytes([9; 32])
}

/// Gives everybody (`S-1-1-0`, whose name depends on the language) rights to a folder.
fn everybody(path: &Path, rights: &str) {
    let status = Command::new("icacls")
        .arg(path)
        .arg("/grant")
        .arg(format!("*S-1-1-0:(OI)(CI){rights}"))
        .status()
        .unwrap();
    assert!(status.success());
}

/// What `icacls` says about a file.
fn rights_of(path: &Path) -> String {
    let output = Command::new("icacls")
        .arg(path)
        .arg("/findsid")
        .arg("*S-1-1-0")
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A junction, which every user may make.
fn junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn a_folder_others_can_change_is_refused() {
    let root = folder();
    let dir = root.path().join("shared");
    fs::create_dir(&dir).unwrap();
    everybody(&dir, "M");
    let error = Store::open(&dir.join("state.sqlite")).unwrap_err();
    assert!(matches!(error, StateError::UnsafeFolder(_)), "{error:?}");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
}

/// Others could have put an approval into a database they could write to.
#[test]
fn what_others_could_write_to_is_not_believed() {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        for (right, believed) in [("R", true), ("M", false)] {
            let root = folder();
            let path = root.path().join("state.sqlite");
            let planted = key();
            Store::open(&path)
                .unwrap()
                .store
                .approve(planted, &digest(), UNIX_EPOCH)
                .unwrap();
            let file = sibling(&path, suffix);
            if !suffix.is_empty() {
                fs::write(&file, b"").unwrap();
            }
            let status = Command::new("icacls")
                .arg(&file)
                .args(["/grant", &format!("*S-1-1-0:{right}")])
                .status()
                .unwrap();
            assert!(status.success());
            let opened = Store::open(&path).unwrap();
            assert_eq!(
                opened.store.is_approved(planted, &digest()).unwrap(),
                believed,
                "{suffix} {right}"
            );
            assert_eq!(
                opened.recovery.map(|recovery| recovery.damage),
                (!believed).then_some(Damage::OpenToOthers),
                "{suffix} {right}"
            );
        }
    }
}

/// SQLite makes its own files with the rights of the folder: they are private because it is.
#[test]
fn a_folder_others_can_read_becomes_private_with_everything_in_it() {
    let root = folder();
    let dir = root.path().join("asya-connect-local");
    fs::create_dir(&dir).unwrap();
    everybody(&dir, "R");
    let path = dir.join("state.sqlite");
    let store = Store::open(&path).unwrap().store;
    store.approve(key(), &digest(), UNIX_EPOCH).unwrap();
    for file in [
        dir.clone(),
        path.clone(),
        sibling(&path, "-wal"),
        sibling(&path, "-shm"),
        sibling(&path, ".lock"),
    ] {
        assert!(file.exists(), "{}", file.display());
        let name = file.file_name().unwrap().to_str().unwrap();
        // `/findsid` names the files in which everybody has rights.
        assert!(!rights_of(&file).contains(name), "{}", file.display());
    }
}

/// Windows lets every user make a junction, and SQLite would open what it points to.
#[test]
fn a_junction_in_a_files_place_is_moved_aside() {
    let target = folder();
    fs::write(target.path().join("inside"), b"kept").unwrap();
    for suffix in ["", "-wal"] {
        let root = folder();
        let path = root.path().join("state.sqlite");
        junction(&sibling(&path, suffix), target.path());
        let opened = Store::open(&path).unwrap();
        let recovery = opened.recovery.unwrap();
        assert_eq!(recovery.damage, Damage::NotARegularFile, "{suffix}");
        assert_eq!(fs::read(target.path().join("inside")).unwrap(), b"kept");
        assert!(path.is_file());
    }
}

#[test]
fn a_junction_to_the_folder_is_the_same_store() {
    let root = folder();
    let real = root.path().join("real");
    let store = Store::open(&real.join("state.sqlite")).unwrap().store;
    let again = root.path().join("again");
    junction(&again, &real);
    assert!(matches!(
        Store::open(&again.join("state.sqlite")).unwrap_err(),
        StateError::AlreadyOpen
    ));
    store.approve(key(), &digest(), UNIX_EPOCH).unwrap();
}

#[test]
fn a_path_longer_than_260_characters_works() {
    let root = folder();
    let mut dir = root.path().to_path_buf();
    for _ in 0..6 {
        dir.push("a folder with a name of fifty characters, or about");
    }
    let path = dir.join("state.sqlite");
    let key = key();
    let store = Store::open(&path).unwrap().store;
    store.approve(key, &digest(), UNIX_EPOCH).unwrap();
    drop(store);
    let store = Store::open(&path).unwrap().store;
    assert!(store.is_approved(key, &digest()).unwrap());
    drop(store);
    // The temporary folder's own removal does not know such paths.
    let first = "a folder with a name of fifty characters, or about";
    let top = Folder::open(root.path(), Privacy::Private).unwrap();
    top.remove_all(&asya_connect_fs::FileName::new(first).unwrap())
        .unwrap();
}

/// Another program holding the file is no damage: nothing is moved aside, no approval is lost.
#[test]
fn a_file_another_program_holds_is_an_error_and_not_damage() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let key = key();
    Store::open(&path)
        .unwrap()
        .store
        .approve(key, &digest(), UNIX_EPOCH)
        .unwrap();
    let holder = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&path)
        .unwrap();
    let error = Store::open(&path).unwrap_err();
    assert!(
        matches!(
            error,
            StateError::Io {
                step: IoStep::OpenFile,
                ..
            } | StateError::Unreadable(_)
        ),
        "{error:?}"
    );
    drop(holder);
    let opened = Store::open(&path).unwrap();
    assert!(opened.recovery.is_none());
    assert!(opened.store.is_approved(key, &digest()).unwrap());
}
