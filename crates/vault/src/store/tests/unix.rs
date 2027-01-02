//! Linux and macOS: modes, symbolic links, pipes.

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::process::Command;

use super::*;

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

/// A new folder no one else can write to, whatever the umask of the tests is.
fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn symlinked_vault_is_saved_next_to_its_target() {
    let dir = tempfile::tempdir().unwrap();
    let target_dir = dir.path().join("real");
    private_dir(&target_dir);
    fs::write(target_dir.join("vault.asyc"), b"x").unwrap();
    let link = dir.path().join("link.asyc");
    symlink(target_dir.join("vault.asyc"), &link).unwrap();
    let paths = open_paths(&link).unwrap();
    assert_eq!(
        paths.main,
        target_dir.canonicalize().unwrap().join("vault.asyc")
    );
    assert_eq!(paths.backup().parent(), paths.main.parent());
    // Saving leaves the link a link.
    create_over(&paths);
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(fs::read(&link).unwrap(), b"new");

    // A link to nothing: nothing to open, and nothing is created in its place or behind it.
    fs::remove_file(&paths.main).unwrap();
    let paths = open_paths(&link).unwrap();
    assert!(!matches!(
        read(&paths, VaultFile::Vault),
        Ok(Found::Bytes(_) | Found::TooLarge)
    ));
    assert!(matches!(
        create(&paths, b"new", &mut none()),
        Err(VaultError::AlreadyExists)
    ));
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(!target_dir.join("vault.asyc").exists());
}

/// Saves `new` over the vault that holds `x`.
fn create_over(paths: &Paths) {
    let plan = saving(b"new", b"x", Backup::Previous(b"x"));
    save(paths, &plan, &mut none(), &mut None).unwrap();
}

#[test]
fn every_file_is_the_users_alone_at_every_step() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let _lock = lock(&paths).unwrap();
    let mut check = |_: IoStep| -> io::Result<()> {
        for entry in fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            assert_eq!(mode(&path), 0o600, "{}", path.display());
        }
        Ok(())
    };
    create(&paths, b"x", &mut check).unwrap();
    for backup in [Backup::Previous(b"x"), Backup::New] {
        let plan = saving(b"x", b"x", backup);
        save(&paths, &plan, &mut check, &mut None).unwrap();
    }
    check(IoStep::SyncFolder).unwrap();
    assert_eq!(mode(&paths.main), 0o600);
    assert_eq!(mode(&paths.backup()), 0o600);
}

#[test]
fn only_regular_files_are_read_and_links_are_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let refused = |which: Which| match read(&paths, which) {
        Err(VaultError::NotAFile(step)) => assert_eq!(step, which.step()),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("read {which:?}"),
    };
    // A FIFO in the vault's place: refused at once, never waited on.
    let made = Command::new("mkfifo").arg(&paths.main).status().unwrap();
    assert!(made.success());
    refused(VaultFile::Vault);
    fs::remove_file(&paths.main).unwrap();
    // A folder.
    fs::create_dir(&paths.main).unwrap();
    refused(VaultFile::Vault);
    fs::remove_dir(&paths.main).unwrap();
    // A link put in place of the backup or the lock file after the folder was opened.
    let elsewhere = dir.path().join("elsewhere");
    fs::write(&elsewhere, b"someone else's file").unwrap();
    symlink(&elsewhere, paths.backup()).unwrap();
    refused(VaultFile::Backup);
    symlink(&elsewhere, paths.lock_path()).unwrap();
    assert!(matches!(
        lock(&paths),
        Err(VaultError::NotAFile(IoStep::Lock))
    ));
    assert_eq!(fs::read(&elsewhere).unwrap(), b"someone else's file");
    // A backup that cannot be read says so, with the system's reason.
    fs::remove_file(paths.backup()).unwrap();
    fs::write(paths.backup(), b"x").unwrap();
    fs::set_permissions(paths.backup(), Permissions::from_mode(0o000)).unwrap();
    // (Root may read everything; a file made by root says so.)
    if fs::metadata(paths.backup()).unwrap().uid() != 0 {
        match read(&paths, VaultFile::Backup) {
            Err(VaultError::Io { step, source }) => {
                assert_eq!(step, IoStep::ReadBackup);
                assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
            }
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("read an unreadable backup"),
        }
    }
}

#[test]
fn every_operation_stays_in_the_folder_that_was_checked() {
    // The folder is swapped for a link to another folder after it was opened: everything
    // still happens in the folder that was checked, nothing in the other one.
    let dir = tempfile::tempdir().unwrap();
    let checked = dir.path().join("checked");
    let paths = open_paths(&checked.join("v")).unwrap();
    let moved = dir.path().join("moved");
    fs::rename(&checked, &moved).unwrap();
    let other = dir.path().join("other");
    fs::create_dir(&other).unwrap();
    symlink(&other, &checked).unwrap();

    let _lock = lock(&paths).unwrap();
    create(&paths, b"one", &mut none()).unwrap();
    let plan = saving(b"two", b"one", Backup::Previous(b"one"));
    save(&paths, &plan, &mut none(), &mut None).unwrap();
    assert!(matches!(read(&paths, VaultFile::Vault), Ok(Found::Bytes(b)) if b == b"two"));
    assert_eq!(fs::read(moved.join("v")).unwrap(), b"two");
    assert_eq!(fs::read(moved.join("v.bak")).unwrap(), b"one");
    assert_eq!(fs::read_dir(&other).unwrap().count(), 0);
}

#[test]
fn the_folder_must_be_private() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("f");
    open_paths(&folder.join("v")).unwrap();
    assert_eq!(mode(&folder), 0o700);
    for (shared, ok) in [
        (0o1777, false),
        (0o730, false),
        (0o702, false),
        (0o755, true),
    ] {
        fs::set_permissions(&folder, Permissions::from_mode(shared)).unwrap();
        let opened = Paths::open(&folder.join("v"), Folder::Existing);
        assert_eq!(opened.is_ok(), ok, "{shared:o}");
        if !ok {
            assert!(matches!(opened, Err(VaultError::UnsafeFolder(_))));
        }
    }
    // A file where the folder should be.
    fs::write(dir.path().join("plain"), b"x").unwrap();
    assert_eq!(
        io_kind(Paths::open(
            &dir.path().join("plain").join("v"),
            Folder::Existing
        )),
        io::ErrorKind::NotADirectory
    );
    // A link as the folder is resolved and its target checked (here: private, so allowed).
    symlink(&folder, dir.path().join("link")).unwrap();
    let through = Paths::open(&dir.path().join("link").join("v"), Folder::Existing).unwrap();
    assert_eq!(through.main, folder.canonicalize().unwrap().join("v"));
}

/// What the link stands for may be on a disk that is not there now.
#[test]
fn a_vault_behind_a_link_that_leads_nowhere_is_not_just_missing() {
    let dir = tempfile::tempdir().unwrap();
    symlink(dir.path().join("unplugged"), dir.path().join("link")).unwrap();
    let path = dir.path().join("link").join("v");
    let error = Paths::open(&path, Folder::Existing).unwrap_err();
    assert!(
        matches!(
            error,
            VaultError::Io {
                step: IoStep::ResolvePath,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(open_paths(&path).is_err());
    assert!(!dir.path().join("unplugged").exists());
}

#[test]
fn files_others_could_open_are_closed_and_told() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    create(&paths, b"one", &mut none()).unwrap();
    assert_eq!(close_to_others(&paths), []);
    fs::write(paths.backup(), b"old").unwrap();
    for (bits, others) in [
        (0o644, ByOthers::Read),
        (0o604, ByOthers::Read),
        (0o664, ByOthers::Write),
        (0o666, ByOthers::Write),
    ] {
        fs::set_permissions(paths.backup(), Permissions::from_mode(bits)).unwrap();
        assert_eq!(
            close_to_others(&paths),
            [Exposure {
                file: VaultFile::Backup,
                others,
                closed: true
            }],
            "{bits:o}"
        );
        assert_eq!(mode(&paths.backup()), 0o600, "{bits:o}");
        assert_eq!(close_to_others(&paths), []);
    }
}

/// A backup that is moved aside during a save was brought by another program after the opening looked.
#[test]
fn a_backup_others_could_open_is_closed_before_it_is_kept() {
    for (bits, others) in [(0o644, ByOthers::Read), (0o666, ByOthers::Write)] {
        let dir = tempfile::tempdir().unwrap();
        let paths = open_paths(&dir.path().join("v")).unwrap();
        create(&paths, b"one", &mut none()).unwrap();
        let bring = || {
            File::create(paths.backup())
                .unwrap()
                .set_len(MAX_FILE_BYTES as u64 + 1)
                .unwrap();
            fs::set_permissions(paths.backup(), Permissions::from_mode(bits)).unwrap();
        };
        bring();
        let mut kept = None;
        let plan = saving(b"two", b"one", Backup::Previous(b"one"));
        let mut is_closed = |step: IoStep| -> io::Result<()> {
            if step == IoStep::MoveBackup {
                assert_eq!(mode(&paths.backup()), 0o600, "before it has its name");
            }
            Ok(())
        };
        save(&paths, &plan, &mut is_closed, &mut kept).unwrap();
        let kept = kept.unwrap();
        assert_eq!(mode(&kept.path), 0o600);
        assert_eq!(
            kept.exposed,
            Some(Exposure {
                file: VaultFile::Backup,
                others,
                closed: true
            })
        );
    }
}

#[test]
fn the_folders_above_must_be_safe_too() {
    let dir = tempfile::tempdir().unwrap();
    let middle = dir.path().canonicalize().unwrap().join("middle");
    private_dir(&middle);
    let folder = middle.join("vault");
    private_dir(&folder);
    for (shared, ok) in [
        (0o775, false),
        (0o757, false),
        (0o1777, true),
        (0o755, true),
    ] {
        fs::set_permissions(&middle, Permissions::from_mode(shared)).unwrap();
        for how in [Folder::Existing, Folder::Create] {
            match Paths::open(&folder.join("v"), how) {
                Ok(_) => assert!(ok, "{shared:o}"),
                // The folder to mend is named for the interface, not in the message.
                Err(VaultError::UnsafeFolder(found)) => {
                    assert!(!ok, "{shared:o}");
                    assert_eq!(found.path, middle);
                }
                Err(other) => panic!("{shared:o}: {other:?}"),
            }
        }
        // Nor is a new folder made below it.
        let new = middle.join(format!("new-{shared:o}"));
        assert_eq!(open_paths(&new.join("v")).is_ok(), ok, "{shared:o}");
        assert_eq!(new.exists(), ok, "{shared:o}");
    }
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
}
