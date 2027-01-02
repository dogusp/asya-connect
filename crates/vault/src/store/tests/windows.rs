//! Windows: access lists, junctions, long paths, files other programs hold.

use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::process::Command;

use super::*;

/// `FILE_SHARE_READ`.
const SHARE_READ: u32 = 1;

/// Lets everybody (`S-1-1-0`, whose name depends on the language) change a folder.
fn open_to_everybody(path: &Path) {
    let status = Command::new("icacls")
        .arg(path)
        .args(["/grant", "*S-1-1-0:(OI)(CI)M"])
        .status()
        .unwrap();
    assert!(status.success());
}

fn one(paths: &Paths) -> Save<'static> {
    create(paths, b"one", &mut none()).unwrap();
    saving(b"two", b"one", Backup::Previous(b"one"))
}

#[test]
fn a_folder_others_can_change_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("f");
    drop(open_paths(&folder.join("v")).unwrap());
    open_to_everybody(&folder);
    for how in [Folder::Existing, Folder::Create] {
        assert!(matches!(
            Paths::open(&folder.join("v"), how),
            Err(VaultError::UnsafeFolder(_))
        ));
    }
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
}

#[test]
fn a_save_never_claims_that_it_outlives_a_power_cut() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let plan = one(&paths);
    assert_eq!(
        save(&paths, &plan, &mut none(), &mut None).unwrap(),
        Saved::Unconfirmed
    );
}

#[test]
fn a_junction_to_the_folder_is_resolved_once() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&real)
        .status()
        .unwrap();
    assert!(status.success());
    let paths = open_paths(&link.join("v")).unwrap();
    assert_eq!(paths.main, real.canonicalize().unwrap().join("v"));
    one(&paths);
    assert_eq!(fs::read(real.join("v")).unwrap(), b"one");
}

#[test]
fn a_path_longer_than_260_characters_works() {
    let dir = tempfile::tempdir().unwrap();
    let mut path = dir.path().to_path_buf();
    for _ in 0..6 {
        path.push("a folder with a name of fifty characters, or about");
    }
    let paths = open_paths(&path.join("vault.asyc")).unwrap();
    let plan = one(&paths);
    let _lock = lock(&paths).unwrap();
    save(&paths, &plan, &mut none(), &mut None).unwrap();
    assert!(matches!(read(&paths, VaultFile::Vault), Ok(Found::Bytes(b)) if b == b"two"));
    assert!(matches!(read(&paths, VaultFile::Backup), Ok(Found::Bytes(b)) if b == b"one"));
}

#[test]
fn files_others_could_open_are_closed_and_told() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    create(&paths, b"one", &mut none()).unwrap();
    for (right, others) in [("R", ByOthers::Read), ("M", ByOthers::Write)] {
        let status = Command::new("icacls")
            .arg(&paths.main)
            .args(["/grant", &format!("*S-1-1-0:{right}")])
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            close_to_others(&paths),
            [Exposure {
                file: VaultFile::Vault,
                others,
                closed: true
            }]
        );
        assert_eq!(close_to_others(&paths), []);
    }
}

/// A backup program reads the vault file and does not let it be replaced: the save fails, says
/// where, and both versions stay as they were.
#[test]
fn a_vault_file_another_program_holds_is_not_lost() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    let plan = one(&paths);
    let holder = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ)
        .open(&paths.main)
        .unwrap();
    let failed = save(&paths, &plan, &mut none(), &mut None).unwrap_err();
    assert_eq!(failed.outcome, Outcome::NotSaved);
    assert!(
        matches!(
            failed.error,
            VaultError::Io {
                step: IoStep::RenameVault,
                ..
            }
        ),
        "{failed:?}"
    );
    assert!(!paths.temp().exists() && !paths.backup_temp().exists());
    drop(holder);
    assert_eq!(fs::read(&paths.main).unwrap(), b"one");
    save(&paths, &plan, &mut none(), &mut None).unwrap();
    assert_eq!(fs::read(&paths.main).unwrap(), b"two");
}

/// A file nobody may read now is an error with the system's reason, never a missing vault.
#[test]
fn a_backup_nobody_may_read_now_is_not_missing() {
    let dir = tempfile::tempdir().unwrap();
    let paths = open_paths(&dir.path().join("v")).unwrap();
    fs::write(paths.backup(), b"x").unwrap();
    let _holder = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(paths.backup())
        .unwrap();
    match read(&paths, VaultFile::Backup) {
        Err(VaultError::Io { step, .. }) => assert_eq!(step, IoStep::ReadBackup),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("read a file another program keeps to itself"),
    }
    assert!(backup_exists(&paths).unwrap());
}
