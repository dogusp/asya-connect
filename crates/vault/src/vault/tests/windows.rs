//! Windows: a file another program holds open cannot be replaced.

use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;

use super::*;

#[test]
fn a_backup_another_program_holds_is_replaced_later() {
    let dir = tempfile::tempdir().unwrap();
    let (path, vault) = create(dir.path());
    drop(vault);
    let bak = backup(&path);
    fs::write(&bak, b"not this vault's").unwrap();
    // It may be read meanwhile (1, `FILE_SHARE_READ`), not replaced.
    let holder = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&bak)
        .unwrap();
    let opened = open(&path, PASSWORD).unwrap();
    drop(holder);
    assert!(
        matches!(
            opened.retire_error,
            Some(VaultError::Io {
                step: IoStep::RenameBackup,
                ..
            })
        ),
        "{:?}",
        opened.retire_error
    );
    let mut vault = opened.vault;
    assert!(vault.is_dirty());
    vault.save().unwrap();
    assert_eq!(fs::read(&bak).unwrap(), fs::read(&path).unwrap());
}
