//! What every system promises, asked of the real file system.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "the helpers of a test fail it by panicking"
)]

mod common;

use std::ops::ControlFlow;

use asya_connect_fs::{
    EntryKind, FileName, Folder, FsError, Marked, Mode, Privacy, Replace, Rights, Synced,
    VolumeKind, mark_downloaded, place_of, read_file,
};
use common::{MAX, name, names, private, text};

#[test]
fn what_is_written_is_read() {
    let root = tempfile::tempdir().unwrap();
    for privacy in [Privacy::Private, Privacy::AsTheFolder] {
        let folder = Folder::open(root.path(), privacy).unwrap();
        let file = name("file");
        let _ = folder.remove_file(&file).unwrap();
        assert!(folder.read(&file, MAX).unwrap().is_none());
        let first = folder.write(&file, b"one", Replace::New).unwrap();
        let second = folder.write(&file, b"two", Replace::Existing).unwrap();
        assert_ne!(first.signature, second.signature);
        assert_ne!(second.folder, Synced::Failed);
        let (bytes, signature) = folder.read(&file, MAX).unwrap().unwrap();
        assert_eq!(
            (bytes.as_slice(), signature),
            (&b"two"[..], second.signature)
        );
        assert_eq!(names(&folder), ["file"]);
    }
}

#[test]
fn reading_stops_at_the_limit() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let _ = folder.write(&name("file"), b"12345", Replace::New).unwrap();
    assert!(folder.read(&name("file"), 5).unwrap().is_some());
    assert!(matches!(
        folder.read(&name("file"), 4),
        Err(FsError::TooLarge { max: 4 })
    ));
    let path = root.path().join("file");
    assert_eq!(read_file(&path, 5).unwrap().unwrap(), b"12345");
    assert!(matches!(
        read_file(&path, 4),
        Err(FsError::TooLarge { max: 4 })
    ));
    assert!(read_file(&root.path().join("none"), 5).unwrap().is_none());
}

#[test]
fn a_folder_is_not_a_file_nor_the_other_way_round() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    folder.make(&name("folder")).unwrap();
    let _ = folder.write(&name("file"), b"", Replace::New).unwrap();
    let is_no_file = |error| matches!(error, FsError::NotAFile);
    assert!(is_no_file(folder.read(&name("folder"), MAX).unwrap_err()));
    assert!(is_no_file(
        folder
            .write(&name("folder"), b"", Replace::Existing)
            .unwrap_err()
    ));
    assert!(is_no_file(folder.remove_file(&name("folder")).unwrap_err()));
    assert!(is_no_file(folder.secure(&name("folder")).unwrap_err()));
    assert!(is_no_file(folder.lock(&name("folder")).unwrap_err()));
    assert!(is_no_file(read_file(root.path(), MAX).unwrap_err()));
    assert!(matches!(
        folder.sub(&name("file")),
        Err(FsError::NotAFolder)
    ));
    assert!(matches!(
        folder.remove_empty(&name("file")),
        Err(FsError::NotAFolder)
    ));
    assert!(matches!(
        Folder::open(&root.path().join("file"), Privacy::AsTheFolder),
        Err(FsError::NotAFolder)
    ));
    // Nothing of this changed anything.
    assert_eq!(names(&folder), ["file", "folder"]);
}

#[test]
fn what_is_missing_is_an_answer_or_its_own_error() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let none = name("none");
    assert!(folder.look(&none).unwrap().is_none());
    assert!(!folder.remove_file(&none).unwrap());
    assert!(!folder.remove_empty(&none).unwrap());
    assert!(!folder.remove_all(&none).unwrap());
    assert!(!folder.secure(&none).unwrap());
    assert_eq!(folder.others(&none).unwrap(), None);
    assert!(matches!(folder.sub(&none), Err(FsError::NotFound)));
    assert!(matches!(
        folder.rename_new(&none, &folder, &name("other")),
        Err(FsError::NotFound)
    ));
    assert!(matches!(
        folder.replace(&none, &name("other")),
        Err(FsError::NotFound)
    ));
    assert!(matches!(
        Folder::open(&root.path().join("none"), Privacy::Private),
        Err(FsError::NotFound)
    ));
}

#[test]
fn a_rename_never_replaces_unasked() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    folder.make(&name("there")).unwrap();
    let there = folder.sub(&name("there")).unwrap();
    let _ = folder.write(&name("a"), b"a", Replace::New).unwrap();
    let _ = there.write(&name("b"), b"b", Replace::New).unwrap();
    assert!(matches!(
        folder.rename_new(&name("a"), &there, &name("b")),
        Err(FsError::AlreadyExists)
    ));
    assert_eq!(text(&there, &name("b")).unwrap(), "b");
    folder.rename_new(&name("a"), &there, &name("c")).unwrap();
    assert_eq!(text(&there, &name("c")).unwrap(), "a");
    assert_eq!(names(&folder), ["there"]);
    there.replace(&name("c"), &name("b")).unwrap();
    assert_eq!(text(&there, &name("b")).unwrap(), "a");
    assert_eq!(names(&there), ["b"]);
}

#[test]
fn a_folder_is_renamed_and_never_over_another() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    for made in ["one", "two"] {
        folder.make(&name(made)).unwrap();
    }
    assert!(matches!(
        folder.make(&name("one")),
        Err(FsError::AlreadyExists)
    ));
    assert!(matches!(
        folder.rename_new(&name("one"), &folder, &name("two")),
        Err(FsError::AlreadyExists)
    ));
    folder
        .rename_new(&name("one"), &folder, &name("three"))
        .unwrap();
    assert_eq!(names(&folder), ["three", "two"]);
}

/// Also where the disk takes `Name` and `name` for the same file.
#[test]
fn the_case_of_a_name_can_be_changed() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let _ = folder.write(&name("web"), b"web", Replace::New).unwrap();
    folder.make(&name("servers")).unwrap();
    for (from, to) in [("web", "Web"), ("servers", "Servers")] {
        folder.rename_new(&name(from), &folder, &name(to)).unwrap();
    }
    assert_eq!(names(&folder), ["Servers", "Web"]);
    assert_eq!(text(&folder, &name("Web")).unwrap(), "web");
}

#[test]
fn listing_gives_every_name_once_and_can_be_stopped() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    // More than one part of a listing on every system.
    let mut expected: Vec<String> = (0..2000).map(|n| format!("a file, number {n}")).collect();
    for name in &expected {
        std::fs::write(root.path().join(name), b"").unwrap();
    }
    expected.sort();
    assert_eq!(names(&folder), expected);
    // Once more with the same folder, and two at a time.
    assert_eq!(names(&folder), expected);
    let mut seen = 0;
    folder
        .names(|_| {
            seen += 1;
            if seen == 1 {
                assert_eq!(names(&folder), expected);
            }
            if seen == 3 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .unwrap();
    assert_eq!(seen, 3);
    // And gone, in batches.
    let above = Folder::open(root.path().parent().unwrap(), Privacy::AsTheFolder).unwrap();
    drop(folder);
    let own = FileName::new(root.path().file_name().unwrap()).unwrap();
    assert!(above.remove_all(&own).unwrap());
    assert!(!root.path().exists());
}

#[test]
fn removing_everything_goes_all_the_way_down() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("a/b/c")).unwrap();
    for file in ["a/1", "a/b/2", "a/b/c/3"] {
        std::fs::write(root.path().join(file), b"x").unwrap();
    }
    let folder = private(root.path());
    assert!(matches!(
        folder.remove_empty(&name("a")),
        Err(FsError::NotEmpty)
    ));
    assert!(folder.remove_all(&name("a")).unwrap());
    assert!(names(&folder).is_empty());
}

#[test]
fn missing_folders_are_made_and_made_again_is_no_error() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("one/two/three");
    let first = Folder::create(&path, Privacy::Private).unwrap();
    let second = Folder::claim(&path).unwrap();
    assert_eq!(first.id().unwrap(), second.id().unwrap());
    let one = Folder::open(&root.path().join("one"), Privacy::Private).unwrap();
    assert_ne!(one.id().unwrap(), first.id().unwrap());
    let sub = one.sub(&name("two")).unwrap().sub(&name("three")).unwrap();
    assert_eq!(sub.id().unwrap(), first.id().unwrap());
    assert!(first.is_writable().unwrap());
    std::fs::write(root.path().join("file"), b"").unwrap();
    assert!(matches!(
        Folder::create(&root.path().join("file/below"), Privacy::Private),
        Err(FsError::NotAFolder)
    ));
}

#[test]
fn a_new_file_is_new() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let mut file = folder.create_file(&name("file")).unwrap();
    file.write_all(b"one ").unwrap();
    file.write_all(b"two").unwrap();
    file.sync().unwrap();
    assert_eq!(file.signature().unwrap().len(), 7);
    drop(file);
    assert_eq!(text(&folder, &name("file")).unwrap(), "one two");
    assert!(matches!(
        folder.create_file(&name("file")),
        Err(FsError::AlreadyExists)
    ));
}

#[test]
fn a_file_with_a_second_name_is_not_secured_nor_locked() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let _ = folder.write(&name("file"), b"", Replace::New).unwrap();
    assert!(folder.secure(&name("file")).unwrap());
    std::fs::hard_link(root.path().join("file"), root.path().join("second")).unwrap();
    assert_eq!(folder.look(&name("file")).unwrap().unwrap().links, 2);
    assert!(matches!(
        folder.secure(&name("file")),
        Err(FsError::Unsafe(_))
    ));
    assert!(matches!(
        folder.lock(&name("file")),
        Err(FsError::Unsafe(_))
    ));
}

/// A path can hold the user's name, and `{:?}` ends up in logs.
#[test]
fn what_is_written_for_logs_has_no_path() {
    let root = tempfile::Builder::new()
        .prefix("somebody")
        .tempdir()
        .unwrap();
    let folder = private(root.path());
    let _ = folder.write(&name("file"), b"", Replace::New).unwrap();
    std::fs::hard_link(root.path().join("file"), root.path().join("second")).unwrap();
    let error = folder.secure(&name("file")).unwrap_err();
    assert!(error.to_string().contains("somebody"));
    let place = place_of(&root.path().join("file")).unwrap();
    for text in [
        format!("{folder:?}"),
        format!("{error:?}"),
        format!("{place:?}"),
    ] {
        assert!(!text.contains("somebody"), "{text}");
    }
}

#[test]
fn a_process_opens_a_lock_file_once() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let first = folder.lock(&name("lock")).unwrap();
    assert!(matches!(folder.lock(&name("lock")), Err(FsError::HeldHere)));
    // Also by another way to the same folder, and under another name.
    let again = private(root.path());
    assert!(matches!(again.lock(&name("lock")), Err(FsError::HeldHere)));
    let other = folder.lock(&name("other")).unwrap();
    assert!(other.try_exclusive().unwrap());
    drop(first);
    let first = folder.lock(&name("lock")).unwrap();
    assert!(first.try_exclusive().unwrap());
}

#[test]
fn a_lock_goes_up_and_down() {
    let root = tempfile::tempdir().unwrap();
    let lock = private(root.path()).lock(&name("lock")).unwrap();
    assert_eq!(lock.held(), None);
    lock.release().unwrap();
    for _ in 0..2 {
        assert!(lock.try_shared().unwrap() && lock.try_shared().unwrap());
        assert_eq!(lock.held(), Some(Mode::Shared));
        assert!(lock.try_exclusive().unwrap() && lock.try_exclusive().unwrap());
        assert_eq!(lock.held(), Some(Mode::Exclusive));
        assert!(lock.try_shared().unwrap());
        assert_eq!(lock.held(), Some(Mode::Shared));
        lock.exclusive().unwrap();
        assert_eq!(lock.held(), Some(Mode::Exclusive));
        lock.release().unwrap();
        assert_eq!(lock.held(), None);
    }
}

/// Two programs that each hold the lock on another file of the same name would both go on.
#[test]
fn a_lock_on_a_file_that_was_replaced_is_none() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let lock = folder.lock(&name("lock")).unwrap();
    assert!(lock.try_shared().unwrap());
    lock.release().unwrap();
    std::fs::remove_file(root.path().join("lock")).unwrap();
    let is_gone = |result: Result<(), FsError>| matches!(result, Err(FsError::NotFound));
    assert!(is_gone(lock.try_exclusive().map(drop)));
    // Another program makes a new one, and has the lock on that.
    std::fs::write(root.path().join("lock"), b"").unwrap();
    assert!(is_gone(lock.try_shared().map(drop)));
    assert!(is_gone(lock.exclusive()));
    assert_eq!(lock.held(), None);
    let new = folder.lock(&name("lock")).unwrap();
    assert!(new.try_exclusive().unwrap());
}

#[test]
fn a_file_is_only_made_private_in_a_private_folder() {
    let root = tempfile::tempdir().unwrap();
    let shared = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    let _ = shared.write(&name("file"), b"", Replace::New).unwrap();
    assert!(shared.secure(&name("file")).is_err());
    assert!(shared.others(&name("file")).is_err());
    assert!(private(root.path()).secure(&name("file")).unwrap());
}

#[test]
fn a_path_leads_to_a_folder_and_a_name() {
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().canonicalize().unwrap();
    let missing = place_of(&root.path().join("none")).unwrap();
    assert_eq!((&missing.folder, &missing.name), (&folder, &name("none")));
    assert!(!missing.dangling);
    std::fs::write(root.path().join("file"), b"").unwrap();
    let found = place_of(&root.path().join("file")).unwrap();
    assert_eq!((found.folder, found.name), (folder, name("file")));
    let far = root.path().join("no/folder/file");
    assert_eq!(
        place_of(&far).unwrap().folder,
        std::path::absolute(root.path()).unwrap().join("no/folder")
    );
}

/// The folder for temporary files of a computer that runs tests is on a disk of its own, which keeps
/// rights.
#[test]
fn this_disk_is_local_and_keeps_rights() {
    let root = tempfile::tempdir().unwrap();
    let volume = private(root.path()).volume().unwrap();
    assert_eq!(volume.kind, VolumeKind::Local);
    assert_eq!(volume.rights, Rights::Kept);
    assert!(!volume.read_only);
}

#[test]
fn looking_tells_what_it_is() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    folder.make(&name("folder")).unwrap();
    let written = folder.write(&name("file"), b"abc", Replace::New).unwrap();
    let file = folder.look(&name("file")).unwrap().unwrap();
    assert_eq!((file.kind, file.links), (EntryKind::File, 1));
    assert_eq!(file.signature, written.signature);
    assert_eq!(file.signature.len(), 3);
    assert!(!file.signature.is_empty());
    let age = file.signature.modified().unwrap().elapsed();
    assert!(age.is_err() || age.unwrap().as_secs() < 3600);
    let found = folder.look(&name("folder")).unwrap().unwrap();
    assert_eq!(found.kind, EntryKind::Folder);
}

/// What was written, or is in a folder, is another version; what a file is called is none.
#[test]
fn a_version_is_that_of_the_contents() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    folder.make(&name("in")).unwrap();
    let inner = folder.sub(&name("in")).unwrap();
    let empty = inner.signature().unwrap();
    assert!(empty.same_contents(&inner.signature().unwrap()));
    assert_eq!(empty.id(), inner.id().unwrap());
    // The disk's clock has to go on.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let first = inner.write(&name("file"), b"abc", Replace::New).unwrap();
    assert!(!empty.same_contents(&inner.signature().unwrap()));
    inner
        .rename_new(&name("file"), &inner, &name("other"))
        .unwrap();
    let renamed = inner.look(&name("other")).unwrap().unwrap().signature;
    assert!(first.signature.same_contents(&renamed));
    let second = inner
        .write(&name("other"), b"abc", Replace::Existing)
        .unwrap();
    assert!(
        !first.signature.same_contents(&second.signature),
        "another file"
    );
}

/// Whatever the system and the disk make of it, the file is the same one and takes its content after.
#[test]
fn a_file_that_was_marked_is_written_as_any_other() {
    let root = tempfile::tempdir().unwrap();
    let folder = Folder::open(root.path(), Privacy::AsTheFolder).unwrap();
    let mut file = folder.create_file(&name("new")).unwrap().into_file();
    let marked = mark_downloaded(&file).unwrap();
    assert_eq!(marked == Marked::NotOffered, cfg!(target_os = "linux"));
    std::io::Write::write_all(&mut file, b"content").unwrap();
    drop(file);
    assert_eq!(text(&folder, &name("new")).unwrap(), "content");
    assert_eq!(names(&folder), ["new"]);
}
