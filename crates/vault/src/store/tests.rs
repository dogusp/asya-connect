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

/// A save of `new` over `old`. None of these bytes are a vault's.
fn saving<'a>(new: &'a [u8], old: &'a [u8], backup: Backup<'a>) -> Save<'a> {
    Save {
        new,
        before: Before::Version(old),
        pending: Vec::new(),
        mine: mine(old),
        backup,
    }
}

fn mine(bytes: &[u8]) -> Mine<'_> {
    Mine {
        vault_id: VaultId([0; 16]),
        generation: 5,
        policy: Policy::TestVectors,
        bytes,
    }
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
    let plan = saving(b"two", b"one", Backup::Previous(b"one"));
    save(&paths, &plan, &mut none(), &mut None).unwrap();
    assert_eq!(fs::read(&paths.main).unwrap(), b"two");
    assert_eq!(fs::read(paths.backup()).unwrap(), b"one");

    // Something else wrote the file: nothing is written.
    fs::write(&paths.main, b"other").unwrap();
    let plan = saving(b"three", b"two", Backup::Previous(b"two"));
    assert!(matches!(
        save(&paths, &plan, &mut none(), &mut None),
        Err(Failed {
            error: VaultError::ChangedOnDisk,
            outcome: Outcome::NotSaved
        })
    ));
    assert_eq!(fs::read(&paths.main).unwrap(), b"other");
    assert_eq!(fs::read(paths.backup()).unwrap(), b"one");
    // Removed: also a change.
    fs::remove_file(&paths.main).unwrap();
    assert!(matches!(
        save(&paths, &plan, &mut none(), &mut None),
        Err(Failed {
            error: VaultError::ChangedOnDisk,
            outcome: Outcome::NotSaved
        })
    ));
}

#[test]
fn save_after_recovery_moves_the_damaged_file_aside() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    fs::write(&paths.main, b"damaged").unwrap();
    fs::write(paths.backup(), b"good").unwrap();
    let found = Found::Bytes(b"damaged".to_vec());
    let plan = Save {
        before: Before::Damaged(&found),
        ..saving(b"repaired", b"good", Backup::Keep)
    };
    save(&paths, &plan, &mut none(), &mut None).unwrap();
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
    let plan = saving(b"new", b"old", Backup::New);
    save(&paths, &plan, &mut none(), &mut None).unwrap();
    assert_eq!(fs::read(&paths.main).unwrap(), b"new");
    assert_eq!(fs::read(paths.backup()).unwrap(), b"new");
}

#[test]
fn leftover_temporary_files_do_not_block_a_save() {
    for (pending, retire, removed) in [
        (false, false, false),
        (true, false, true),
        (false, true, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        create(&paths, b"one", &mut none()).unwrap();
        let stale = [
            leave(&paths.main_name, &paths),
            leave(&paths.backup_name, &paths),
        ];
        let plan = Save {
            pending: if pending {
                vec![b"lost".as_slice()]
            } else {
                vec![]
            },
            ..saving(
                b"two",
                b"one",
                if retire {
                    Backup::New
                } else {
                    Backup::Previous(b"one")
                },
            )
        };
        save(&paths, &plan, &mut none(), &mut None).unwrap();
        assert_eq!(fs::read(&paths.main).unwrap(), b"two");
        // One that can still get the vault file's name, or has a way in that was removed, is gone. The
        // others wait for the next opening.
        for path in &stale {
            assert_eq!(!path.exists(), removed, "{pending} {retire}");
        }
        remove_stale(&paths).unwrap();
        assert_eq!(paths.temporaries(), Vec::<PathBuf>::new());
    }
}

/// Leaves a temporary file for `target`, as a save that was interrupted does.
fn leave(target: &FileName, paths: &Paths) -> PathBuf {
    let path = paths.sibling(&target.temporary().unwrap());
    fs::write(&path, b"stale").unwrap();
    path
}

/// A rename that a server does late finds the file it was asked for, or none: never one that is being
/// written.
#[test]
fn every_save_has_temporary_names_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    let mut count = 0;
    let mut look = |step: IoStep| -> io::Result<()> {
        if step == IoStep::SyncTemp {
            count += 1;
            seen.extend(paths.temporaries());
        }
        Ok(())
    };
    create(&paths, b"one", &mut look).unwrap();
    for backup in [Backup::Previous(b"one"), Backup::New] {
        let plan = saving(b"one", b"one", backup);
        save(&paths, &plan, &mut look, &mut None).unwrap();
    }
    assert_eq!(seen.len(), count);
    assert_eq!(count, 5);
    assert_eq!(paths.temporaries(), Vec::<PathBuf>::new());
}

#[test]
fn damaged_files_never_replace_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    // Three damaged versions moved aside within the same second keep three names.
    for content in [b"one", b"two", b"six"] {
        fs::write(&paths.main, content).unwrap();
        move_aside(&paths, VaultFile::Vault, Aside::Damaged).unwrap();
    }
    let listed = || -> Vec<PathBuf> {
        let copies = copies_aside(&paths, Aside::Damaged).unwrap();
        assert!(copies.iter().all(|copy| copy.size == 3));
        copies.into_iter().map(|copy| copy.path).collect()
    };
    let copies = listed();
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
    assert_eq!(listed(), copies);
    assert!(!remove_aside(&paths, Aside::Damaged, &dir.path().join("w.damaged-1")).unwrap());
    assert!(dir.path().join("w.damaged-1").exists());
    assert!(remove_aside(&paths, Aside::Damaged, &copies[0]).unwrap());
    assert_eq!(listed().len(), 2);
}

#[test]
fn read_stops_past_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("big")).unwrap();
    assert!(matches!(read(&paths, VaultFile::Vault), Ok(Found::Missing)));
    let file = File::create(&paths.main).unwrap();
    file.set_len(MAX_FILE_BYTES as u64 + 10).unwrap();
    assert!(matches!(
        read(&paths, VaultFile::Vault),
        Ok(Found::TooLarge)
    ));
}

#[test]
fn a_folder_in_a_files_place_is_named_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    for (path, which) in [
        (paths.main.clone(), VaultFile::Vault),
        (paths.backup(), VaultFile::Backup),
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
    // One with the name of a temporary file is in nobody's way, and stays.
    let folder = paths.sibling(&paths.main_name.temporary().unwrap());
    fs::create_dir(&folder).unwrap();
    create(&paths, b"new", &mut none()).unwrap();
    remove_stale(&paths).unwrap();
    assert!(folder.is_dir());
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
    let error = create(&paths, b"one", &mut failing_at(IoStep::SyncTemp)).unwrap_err();
    assert!(
        matches!(&error, VaultError::Io { step: IoStep::SyncTemp, source }
            if source.kind() == io::ErrorKind::StorageFull),
        "{error:?}"
    );
}

fn failing_at(wanted: IoStep) -> impl FnMut(IoStep) -> io::Result<()> {
    move |step| {
        if step == wanted {
            Err(io::ErrorKind::StorageFull.into())
        } else {
            Ok(())
        }
    }
}

/// The file has its name then: an error would say that no vault was made.
#[test]
fn a_new_vault_whose_folder_cannot_be_flushed_was_created() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let saved = create(&paths, b"one", &mut failing_at(IoStep::SyncFolder)).unwrap();
    assert_eq!(saved, Saved::Unconfirmed);
    assert_eq!(fs::read(&paths.main).unwrap(), b"one");
}

/// A vault that appears while another one is being made is not overwritten.
#[test]
fn a_vault_that_came_while_one_was_made_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let main = paths.main.clone();
    let result = create(&paths, b"new", &mut |step| {
        if step == IoStep::RenameVault {
            fs::write(&main, b"theirs").unwrap();
        }
        Ok(())
    });
    assert!(matches!(result, Err(VaultError::AlreadyExists)));
    assert_eq!(fs::read(&paths.main).unwrap(), b"theirs");
    assert_eq!(paths.temporaries(), Vec::<PathBuf>::new());
}

/// A rename that was done, and whose answer said it was not.
#[test]
fn an_error_from_the_rename_is_not_believed() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let mut done_all_the_same = |step: IoStep| {
        if step == IoStep::RenameVault {
            let temporaries = paths.temporaries();
            assert_eq!(temporaries.len(), 1);
            fs::rename(&temporaries[0], &paths.main).unwrap();
            return Err(io::Error::other("the answer was lost"));
        }
        Ok(())
    };
    create(&paths, b"one", &mut done_all_the_same).unwrap();
    assert_eq!(fs::read(&paths.main).unwrap(), b"one");
    let plan = saving(b"two", b"one", Backup::New);
    save(&paths, &plan, &mut done_all_the_same, &mut None).unwrap();
    assert_eq!(fs::read(&paths.main).unwrap(), b"two");
    // It went on to what comes after the rename.
    assert_eq!(fs::read(paths.backup()).unwrap(), b"two");
}

#[test]
fn what_an_error_from_the_rename_means_is_seen_in_the_file() {
    let old = Found::Bytes(b"old".to_vec());
    let new = Found::Bytes(b"new".to_vec());
    let other = Found::Bytes(b"other".to_vec());
    let plain = || FsError::Io(io::Error::other("x"));
    let unreachable = || FsError::Unreachable(io::Error::other("x"));
    let two_names = || FsError::TwoNames(io::Error::other("x"));
    for (error, now, wanted) in [
        (plain(), Some(&old), Outcome::NotSaved),
        (plain(), Some(&new), Outcome::Saved),
        (plain(), Some(&other), Outcome::Unknown),
        (plain(), None, Outcome::Unknown),
        // The server may still do it.
        (unreachable(), Some(&old), Outcome::Unknown),
        (unreachable(), Some(&new), Outcome::Saved),
        (unreachable(), None, Outcome::Unknown),
        (two_names(), Some(&old), Outcome::Unknown),
        (two_names(), Some(&new), Outcome::Saved),
    ] {
        let is_before = |found: &Found| matches!(found, Found::Bytes(bytes) if bytes == b"old");
        assert_eq!(
            after_rename(&error, now, b"new", is_before),
            wanted,
            "{error:?}"
        );
    }
}

/// Another program wrote the vault file while this one was writing its temporary files.
#[test]
fn a_version_that_came_during_the_save_is_not_overwritten() {
    let found = Found::Bytes(b"damaged".to_vec());
    for recovered in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        let plan = if recovered {
            fs::write(&paths.main, b"damaged").unwrap();
            fs::write(paths.backup(), b"old").unwrap();
            Save {
                before: Before::Damaged(&found),
                ..saving(b"new", b"old", Backup::Keep)
            }
        } else {
            create(&paths, b"old", &mut none()).unwrap();
            saving(b"new", b"old", Backup::Previous(b"old"))
        };
        let main = paths.main.clone();
        let failed = save(
            &paths,
            &plan,
            &mut |step| {
                if step == IoStep::SyncTemp {
                    fs::write(&main, b"theirs").unwrap();
                }
                Ok(())
            },
            &mut None,
        )
        .unwrap_err();
        assert!(
            matches!(failed.error, VaultError::ChangedOnDisk),
            "{failed:?}"
        );
        assert_eq!(failed.outcome, Outcome::NotSaved);
        assert_eq!(fs::read(&paths.main).unwrap(), b"theirs");
        assert_eq!(paths.temporaries(), Vec::<PathBuf>::new());
    }
}

/// After a recovery only the file that was found damaged is moved aside.
#[test]
fn a_file_put_back_after_a_recovery_is_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    fs::write(paths.backup(), b"good").unwrap();
    for (found, now, fine) in [
        (Found::Missing, None, true),
        (Found::Missing, Some("restored"), false),
        (Found::Bytes(b"damaged".to_vec()), Some("damaged"), true),
        (Found::Bytes(b"damaged".to_vec()), None, true),
        (Found::Bytes(b"damaged".to_vec()), Some("restored"), false),
        (Found::TooLarge, Some("restored"), false),
    ] {
        let _ = fs::remove_file(&paths.main);
        if let Some(now) = now {
            fs::write(&paths.main, now).unwrap();
        }
        let plan = Save {
            before: Before::Damaged(&found),
            ..saving(b"repaired", b"good", Backup::Keep)
        };
        let result = save(&paths, &plan, &mut none(), &mut None);
        if fine {
            result.unwrap();
            assert_eq!(fs::read(&paths.main).unwrap(), b"repaired");
        } else {
            assert!(matches!(
                result,
                Err(Failed {
                    error: VaultError::ChangedOnDisk,
                    outcome: Outcome::NotSaved
                })
            ));
            assert_eq!(fs::read(&paths.main).unwrap(), b"restored");
        }
    }
}

/// A backup that cannot be judged is not in the way of a save, and is not lost by it.
#[test]
fn a_backup_too_large_to_read_is_moved_aside() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    create(&paths, b"one", &mut none()).unwrap();
    File::create(paths.backup())
        .unwrap()
        .set_len(MAX_FILE_BYTES as u64 + 1)
        .unwrap();
    let mut kept = None;
    let plan = saving(b"two", b"one", Backup::Previous(b"one"));
    save(&paths, &plan, &mut none(), &mut kept).unwrap();
    let kept = kept.unwrap();
    assert_eq!(kept.reason, KeptReason::Unreadable);
    assert!(kept.is_new);
    assert_eq!(
        copies_aside(&paths, Aside::Kept).unwrap(),
        [OldCopy {
            path: kept.path,
            size: MAX_FILE_BYTES as u64 + 1
        }]
    );
    assert_eq!(fs::read(paths.backup()).unwrap(), b"one");
}
