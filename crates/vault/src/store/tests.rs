//! What is the same on every system. Modes, symbolic links and pipes are in `tests/unix.rs`,
//! access lists, junctions and files other programs hold in `tests/windows.rs`.

use std::fs::{self, File};

use super::*;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

fn none() -> impl FnMut(IoStep) -> io::Result<()> {
    |_| Ok(())
}

fn open_paths(path: &Path) -> Result<Paths, VaultError> {
    Paths::open(path, Folder::Create)
}

fn io_kind(result: Result<Paths, VaultError>) -> io::ErrorKind {
    match result {
        Err(VaultError::Io { source, .. }) => source.kind(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn siblings_sit_next_to_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().canonicalize().unwrap();
    let paths = open_paths(&dir.path().join("vault.asyc")).unwrap();
    assert_eq!(paths.main, folder.join("vault.asyc"));
    assert_eq!(paths.backup(), folder.join("vault.asyc.bak"));
    assert_eq!(paths.temp(), folder.join("vault.asyc.tmp"));
    assert_eq!(paths.backup_temp(), folder.join("vault.asyc.bak.tmp"));
    assert_eq!(paths.lock_path(), folder.join("vault.asyc.lock"));
    // `..` and `.` in the folder's path are resolved before anything is opened.
    fs::create_dir(dir.path().join("sub")).unwrap();
    let roundabout = dir
        .path()
        .join("sub")
        .join("..")
        .join(".")
        .join("vault.asyc");
    assert_eq!(
        open_paths(&roundabout).unwrap().main,
        folder.join("vault.asyc")
    );
    assert_eq!(
        io_kind(Paths::open(Path::new("/"), Folder::Existing)),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        io_kind(Paths::open(&dir.path().join(".."), Folder::Existing)),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn lock_is_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let first = lock(&paths).unwrap();
    assert!(matches!(lock(&paths), Err(VaultError::InUse)));
    drop(first);
    lock(&paths).unwrap();
}

/// A lock on a file that no longer has the name keeps nobody out, so it is never taken for one.
#[test]
fn a_lock_file_removed_while_it_is_locked_is_opened_again() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let mut times = 0;
    let held = lock_steps(&paths, &mut || {
        times += 1;
        if times == 1 {
            fs::remove_file(paths.lock_path()).unwrap();
        }
    })
    .unwrap();
    assert_eq!(times, 2);
    // It is the lock on the file that has the name: nobody else gets one.
    assert!(paths.lock_path().is_file());
    assert!(matches!(lock(&paths), Err(VaultError::InUse)));
    drop(held);

    // Removed every time: an end, and nothing stays held.
    let mut times = 0;
    let refused = lock_steps(&paths, &mut || {
        times += 1;
        fs::remove_file(paths.lock_path()).unwrap();
    });
    assert!(matches!(refused, Err(VaultError::InUse)));
    assert_eq!(times, LOCK_TRIES);
    lock(&paths).unwrap();
}

#[test]
fn create_refuses_to_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    create(&paths, b"one", &mut none()).unwrap();
    assert!(matches!(
        create(&paths, b"two", &mut none()),
        Err(VaultError::AlreadyExists)
    ));
    assert_eq!(fs::read(&paths.main).unwrap(), b"one");
    // A backup alone also counts as a vault.
    fs::rename(&paths.main, paths.backup()).unwrap();
    assert!(matches!(
        create(&paths, b"two", &mut none()),
        Err(VaultError::AlreadyExists)
    ));
}

#[test]
fn save_keeps_the_previous_version_and_notices_changes() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    create(&paths, b"one", &mut none()).unwrap();
    let plan = Save {
        new: b"two",
        expected: Some(b"one"),
        backup: Backup::Previous(b"one"),
    };
    save(&paths, &plan, &mut none()).unwrap();
    assert_eq!(fs::read(&paths.main).unwrap(), b"two");
    assert_eq!(fs::read(paths.backup()).unwrap(), b"one");

    // Something else wrote the file: nothing is written.
    fs::write(&paths.main, b"other").unwrap();
    let plan = Save {
        new: b"three",
        expected: Some(b"two"),
        backup: Backup::Previous(b"two"),
    };
    assert!(matches!(
        save(&paths, &plan, &mut none()),
        Err(Failed {
            error: VaultError::ChangedOnDisk,
            replaced: false
        })
    ));
    assert_eq!(fs::read(&paths.main).unwrap(), b"other");
    assert_eq!(fs::read(paths.backup()).unwrap(), b"one");
    // Removed: also a change.
    fs::remove_file(&paths.main).unwrap();
    assert!(matches!(
        save(&paths, &plan, &mut none()),
        Err(Failed {
            error: VaultError::ChangedOnDisk,
            replaced: false
        })
    ));
}

#[test]
fn save_after_recovery_moves_the_damaged_file_aside() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    fs::write(&paths.main, b"damaged").unwrap();
    fs::write(paths.backup(), b"good").unwrap();
    let plan = Save {
        new: b"repaired",
        expected: None,
        backup: Backup::Keep,
    };
    save(&paths, &plan, &mut none()).unwrap();
    assert_eq!(fs::read(&paths.main).unwrap(), b"repaired");
    assert_eq!(fs::read(paths.backup()).unwrap(), b"good");
    let aside: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("v.damaged-"))
        .collect();
    assert_eq!(aside.len(), 1);
    assert_eq!(fs::read(dir.path().join(&aside[0])).unwrap(), b"damaged");
}

#[test]
fn save_with_a_new_backup_leaves_no_previous_version() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    create(&paths, b"old", &mut none()).unwrap();
    let plan = Save {
        new: b"new",
        expected: Some(b"old"),
        backup: Backup::New,
    };
    save(&paths, &plan, &mut none()).unwrap();
    assert_eq!(fs::read(&paths.main).unwrap(), b"new");
    assert_eq!(fs::read(paths.backup()).unwrap(), b"new");
}

#[test]
fn leftover_temporary_files_do_not_block_a_save() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    create(&paths, b"one", &mut none()).unwrap();
    fs::write(paths.temp(), b"stale").unwrap();
    fs::write(paths.backup_temp(), b"stale").unwrap();
    let plan = Save {
        new: b"two",
        expected: Some(b"one"),
        backup: Backup::Previous(b"one"),
    };
    save(&paths, &plan, &mut none()).unwrap();
    assert_eq!(fs::read(&paths.main).unwrap(), b"two");
    assert!(!paths.temp().exists());
    assert!(!paths.backup_temp().exists());
}

#[test]
fn damaged_files_never_replace_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    // Three damaged versions moved aside within the same second keep three names.
    for content in [b"one", b"two", b"six"] {
        fs::write(&paths.main, content).unwrap();
        move_damaged(&paths).unwrap();
    }
    let copies = damaged_copies(&paths).unwrap();
    assert_eq!(copies.len(), 3, "{copies:?}");
    let mut contents: Vec<Vec<u8>> = copies.iter().map(|c| fs::read(c).unwrap()).collect();
    contents.sort();
    assert_eq!(
        contents,
        [b"one".to_vec(), b"six".to_vec(), b"two".to_vec()]
    );
    // Only files named after this vault count, and only they are removed.
    fs::write(dir.path().join("v.damaged-"), b"x").unwrap();
    fs::write(dir.path().join("w.damaged-1"), b"x").unwrap();
    fs::create_dir(dir.path().join("v.damaged-dir")).unwrap();
    assert_eq!(damaged_copies(&paths).unwrap(), copies);
    assert!(!remove_damaged(&paths, &dir.path().join("w.damaged-1")).unwrap());
    assert!(dir.path().join("w.damaged-1").exists());
    assert!(remove_damaged(&paths, &copies[0]).unwrap());
    assert_eq!(damaged_copies(&paths).unwrap().len(), 2);
}

#[test]
fn read_stops_past_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("big")).unwrap();
    assert!(matches!(read(&paths, Which::Vault), Ok(Found::Missing)));
    let file = File::create(&paths.main).unwrap();
    file.set_len(MAX_FILE_BYTES as u64 + 10).unwrap();
    assert!(matches!(read(&paths, Which::Vault), Ok(Found::TooLarge)));
}

#[test]
fn a_folder_in_a_files_place_is_named_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    for (path, which) in [
        (paths.main.clone(), Which::Vault),
        (paths.backup(), Which::Backup),
    ] {
        fs::create_dir(&path).unwrap();
        match read(&paths, which) {
            Err(VaultError::NotAFile(step)) => assert_eq!(step, which.step()),
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("read {which:?}"),
        }
        // It has the name of a vault, so no vault is made over it.
        assert!(matches!(
            create(&paths, b"new", &mut none()),
            Err(VaultError::AlreadyExists)
        ));
        fs::remove_dir(&path).unwrap();
    }
    fs::create_dir(paths.temp()).unwrap();
    assert!(matches!(
        create(&paths, b"new", &mut none()),
        Err(VaultError::NotAFile(IoStep::RemoveStale))
    ));
    assert!(paths.temp().is_dir());
}

#[test]
fn a_missing_folder_is_made_only_to_create_a_vault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("one").join("two").join("v");
    assert!(matches!(
        Paths::open(&path, Folder::Existing),
        Err(VaultError::NotFound)
    ));
    assert!(!dir.path().join("one").exists());
    let paths = open_paths(&path).unwrap();
    let saved = create(&paths, b"one", &mut none()).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"one");
    // Only Windows cannot say that a name is on the disk.
    assert_eq!(saved == Saved::Unconfirmed, cfg!(windows));
}

#[test]
fn a_save_is_only_as_sure_as_its_least_sure_step() {
    use Saved::{Confirmed, Unconfirmed};
    assert_eq!(Confirmed.and(Confirmed), Confirmed);
    assert_eq!(Confirmed.and(Unconfirmed), Unconfirmed);
    assert_eq!(Unconfirmed.and(Confirmed), Unconfirmed);
}

#[test]
fn a_failing_step_gives_the_systems_error_and_its_own_name() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let error = create(&paths, b"one", &mut |step| {
        if step == IoStep::SyncFolder {
            Err(io::ErrorKind::StorageFull.into())
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(
        matches!(&error, VaultError::Io { step: IoStep::SyncFolder, source }
            if source.kind() == io::ErrorKind::StorageFull),
        "{error:?}"
    );
}
