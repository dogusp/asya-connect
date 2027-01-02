//! The store on disk on Linux and macOS: modes and symbolic links.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use asya_connect_model::{ConnectionId, PowersDigest, SourceId};
use asya_connect_state::{ConnectionKey, Damage, IoStep, Opened, StateError, Store};
use common::{folder, sibling};

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn open(path: &Path) -> Opened {
    Store::open(path).unwrap()
}

fn key() -> ConnectionKey {
    ConnectionKey::new(SourceId::generate(), ConnectionId::generate())
}

fn digest() -> PowersDigest {
    PowersDigest::from_bytes([9; 32])
}

/// A new folder no one else can write to, whatever the umask of the tests is.
fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

/// Opens `path`, expects it to be moved aside for `damage`, and returns the copy's path.
fn expect_recovery(path: &Path, damage: Damage) -> PathBuf {
    let opened = open(path);
    let recovery = opened.recovery.expect("the damaged file was moved aside");
    assert_eq!(recovery.damage, damage);
    // The fresh store is empty, and as private as any.
    assert!(!opened.store.is_approved(key(), &digest()).unwrap());
    assert_eq!(mode(path), 0o600);
    recovery.moved_to.expect("a copy was kept")
}

#[test]
fn a_new_store_is_private() {
    let root = folder();
    let path = root.path().join("asya-connect").join("state.sqlite");
    let opened = open(&path);
    assert!(opened.recovery.is_none());
    let store = opened.store;
    assert_eq!(mode(&root.path().join("asya-connect")), 0o700);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&sibling(&path, ".lock")), 0o600);
    store.approve(key(), &digest(), UNIX_EPOCH).unwrap();
    // SQLite gives its own files the database file's mode.
    for suffix in ["-wal", "-shm"] {
        assert_eq!(mode(&sibling(&path, suffix)), 0o600, "{suffix}");
    }
}

#[test]
fn wider_modes_of_our_own_files_and_folder_are_narrowed() {
    let root = folder();
    let dir = root.path().join("asya-connect");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let path = dir.join("state.sqlite");
    fs::write(&path, b"").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    open(&path);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&path), 0o600);
    // A file of ours the user cannot even read is ours to set right, not damage.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let opened = open(&path);
    assert!(opened.recovery.is_none());
    assert_eq!(mode(&path), 0o600);
}

/// Others could have put an approval into a database they could write to: making it private now would
/// make theirs ours.
#[test]
fn what_others_could_write_to_is_not_believed() {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        for (bits, believed) in [(0o644, true), (0o664, false), (0o666, false)] {
            let root = folder();
            let path = root.path().join("state.sqlite");
            let planted = key();
            open(&path)
                .store
                .approve(planted, &digest(), UNIX_EPOCH)
                .unwrap();
            let file = sibling(&path, suffix);
            if !suffix.is_empty() {
                fs::write(&file, b"").unwrap();
            }
            fs::set_permissions(&file, fs::Permissions::from_mode(bits)).unwrap();
            let opened = open(&path);
            let why = format!("{suffix} {bits:o}");
            assert_eq!(
                opened.store.is_approved(planted, &digest()).unwrap(),
                believed,
                "{why}"
            );
            assert_eq!(
                opened.recovery.map(|recovery| recovery.damage),
                (!believed).then_some(Damage::OpenToOthers),
                "{why}"
            );
            assert_eq!(mode(&path), 0o600, "{why}");
        }
    }
}

#[test]
fn a_folder_others_can_write_to_is_refused() {
    let root = folder();
    let dir = root.path().join("shared");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
    let error = Store::open(&dir.join("state.sqlite")).unwrap_err();
    assert!(matches!(error, StateError::UnsafeFolder(_)), "{error:?}");
    assert!(!dir.join("state.sqlite").exists());

    let below = dir.join("below");
    fs::create_dir(&below).unwrap();
    fs::set_permissions(&below, fs::Permissions::from_mode(0o700)).unwrap();
    let error = Store::open(&below.join("state.sqlite")).unwrap_err();
    assert!(matches!(error, StateError::UnsafeFolder(_)), "{error:?}");
}

#[test]
fn a_linked_folder_is_resolved_once() {
    let root = folder();
    let real = root.path().join("real");
    private_dir(&real);
    symlink(&real, root.path().join("link")).unwrap();
    let store = open(&root.path().join("link").join("state.sqlite")).store;
    assert_eq!(
        store.path(),
        Some(fs::canonicalize(&real).unwrap().join("state.sqlite"))
    );
    assert!(real.join("state.sqlite").is_file());
}

#[test]
fn links_are_moved_aside_and_their_targets_left_alone() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let target = root.path().join("target");
    fs::write(&target, b"not ours to touch").unwrap();
    symlink(&target, &path).unwrap();
    let copy = expect_recovery(&path, Damage::NotARegularFile);
    assert!(
        fs::symlink_metadata(&copy)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&target).unwrap(), b"not ours to touch");

    // A link in place of the write-ahead log moves the whole set aside.
    let root = folder();
    let path = root.path().join("state.sqlite");
    drop(open(&path));
    symlink(&target, sibling(&path, "-wal")).unwrap();
    let copy = expect_recovery(&path, Damage::NotARegularFile);
    assert!(
        fs::symlink_metadata(sibling(&copy, "-wal"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&target).unwrap(), b"not ours to touch");
}

/// A planted approval would otherwise be read from the database behind the link.
#[test]
fn a_linked_database_is_never_opened() {
    let root = folder();
    let elsewhere = folder();
    let planted = elsewhere.path().join("state.sqlite");
    let key = key();
    open(&planted)
        .store
        .approve(key, &digest(), UNIX_EPOCH)
        .unwrap();
    let path = root.path().join("state.sqlite");
    symlink(&planted, &path).unwrap();
    let opened = open(&path);
    assert_eq!(opened.recovery.unwrap().damage, Damage::NotARegularFile);
    assert!(!opened.store.is_approved(key, &digest()).unwrap());
    assert!(!fs::symlink_metadata(&path).unwrap().is_symlink());
}

#[test]
fn a_link_in_the_lock_files_place_is_refused() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let target = root.path().join("target");
    fs::write(&target, b"the user's").unwrap();
    symlink(&target, sibling(&path, ".lock")).unwrap();
    match Store::open(&path).unwrap_err() {
        StateError::Io {
            step: IoStep::Lock, ..
        } => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&target).unwrap(), b"the user's");
    assert!(!path.exists());
}

#[test]
fn a_link_to_the_folder_is_the_same_store() {
    let root = folder();
    let path = root.path().join("state.sqlite");
    let store = open(&path).store;
    symlink(root.path(), root.path().join("again")).unwrap();
    assert!(matches!(
        Store::open(&root.path().join("again").join("state.sqlite")).unwrap_err(),
        StateError::AlreadyOpen
    ));
    // The refused second open took nothing from the first.
    store.approve(key(), &digest(), UNIX_EPOCH).unwrap();
}
